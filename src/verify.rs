//! Independent checks of a merged trace against the kernel's own record of
//! what ran when, using trace_processor_shell.

use crate::bail;
use crate::util::{Context, Result};
use crate::writer::{KERNEL_CATEGORY, USER_CATEGORY};
use std::path::{Path, PathBuf};
use std::process::Command;

/// How long the kernel goes on running a task after its sched_switch event
/// (measured: under 5us).
const SWITCH_OUT_NS: u64 = 10_000;

/// Per thread with PT slices, checks that every slice boundary lies inside a
/// Running interval of that thread (from sched_switch; kernel code may also
/// be up to SWITCH_OUT_NS after one, as the sched_switch event is written
/// before the old task has switched itself out). If the system trace has
/// syscalls, also checks that user code's boundaries lie outside them (user
/// code cannot run during a syscall), except in the syscalls in which tracing
/// started or stopped.
///
/// One CSV row per thread: tid, name, boundaries, in Running, user
/// boundaries, user boundaries in a syscall, has scheduler data, has syscalls.
fn query() -> String {
    format!(
        r#"
INCLUDE PERFETTO MODULE intervals.intersect;

CREATE PERFETTO TABLE _pt_points AS
SELECT row_number() OVER () AS id, ts, 1 AS dur, utid, user FROM (
  SELECT s.ts AS ts, t.utid, s.category = '{USER_CATEGORY}' AS user
  FROM slice s JOIN thread_track t ON s.track_id = t.id
  WHERE s.category IN ('{USER_CATEGORY}', '{KERNEL_CATEGORY}')
  UNION ALL
  SELECT s.ts + max(s.dur, 1) - 1, t.utid, s.category = '{USER_CATEGORY}'
  FROM slice s JOIN thread_track t ON s.track_id = t.id
  WHERE s.category IN ('{USER_CATEGORY}', '{KERNEL_CATEGORY}')
);

CREATE PERFETTO TABLE _running AS
SELECT id, ts, dur, utid FROM thread_state WHERE state = 'Running' AND dur > 0;

CREATE PERFETTO TABLE _running_kernel AS
SELECT id, ts, dur + {SWITCH_OUT_NS} AS dur, utid FROM _running;

CREATE PERFETTO TABLE _syscalls AS
SELECT s.id, s.ts + 1 AS ts, s.dur - 2 AS dur, t.utid
FROM slice s JOIN thread_track t ON s.track_id = t.id
WHERE s.name GLOB 'sys_*' AND s.dur > 2;

CREATE PERFETTO TABLE _user_points AS SELECT * FROM _pt_points WHERE user;
CREATE PERFETTO TABLE _kernel_points AS SELECT * FROM _pt_points WHERE NOT user;

CREATE PERFETTO TABLE _in_running AS
SELECT DISTINCT id_0 AS id FROM _interval_intersect!((_user_points, _running), (utid))
UNION
SELECT DISTINCT id_0 AS id FROM _interval_intersect!((_kernel_points, _running_kernel), (utid));

-- Syscalls the thread was in when its tracing started or stopped hold that
-- start or stop, not function boundaries.
CREATE PERFETTO TABLE _edges AS
SELECT utid, min(ts) AS first, max(ts) AS last FROM _pt_points GROUP BY utid;

CREATE PERFETTO TABLE _traced_syscalls AS
SELECT s.* FROM _syscalls s JOIN _edges e USING (utid)
WHERE s.ts > e.first AND s.ts + s.dur < e.last;

CREATE PERFETTO TABLE _in_syscall AS
SELECT DISTINCT id_0 AS id FROM _interval_intersect!((_user_points, _traced_syscalls), (utid));

SELECT t.tid, replace(coalesce(t.name, ''), ',', ' ') AS name,
  count(*) AS points,
  sum(p.id IN (SELECT id FROM _in_running)) AS running,
  sum(p.user) AS user_points,
  sum(p.id IN (SELECT id FROM _in_syscall)) AS in_syscall,
  p.utid IN (SELECT utid FROM thread_state) AS has_sched,
  EXISTS (SELECT 1 FROM _syscalls) AS has_syscalls
FROM _pt_points p JOIN thread t USING (utid)
GROUP BY p.utid ORDER BY points DESC;
"#
    )
}

pub fn find_trace_processor(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(p) = std::env::var_os("TRACE_PROCESSOR") {
        return Some(p.into());
    }
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join("trace_processor_shell"))
        .find(|p| p.exists())
}

/// Returns true if all checks pass.
/// `trace` is a merged trace, or a record directory holding trace.pftrace.gz.
pub fn verify(trace: &Path, tp: Option<&Path>) -> Result<bool> {
    let in_dir = trace.join("trace.pftrace.gz");
    let trace = if trace.is_dir() {
        in_dir.as_path()
    } else {
        trace
    };
    let Some(tp) = find_trace_processor(tp) else {
        bail!("trace_processor_shell not found (use --tp or $TRACE_PROCESSOR)");
    };
    let sql = std::env::temp_dir().join(format!("pt-perfetto-verify-{}.sql", std::process::id()));
    std::fs::write(&sql, query()).context(|| format!("write {}", sql.display()))?;
    let out = Command::new(&tp)
        .arg("-q")
        .arg(&sql)
        .arg(trace)
        .output()
        .context(|| format!("run {}", tp.display()));
    let _ = std::fs::remove_file(&sql);
    let out = out?;
    if !out.status.success() {
        bail!(
            "{} failed:\n{}",
            tp.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let threads: Vec<Thread> = stdout.lines().filter_map(Thread::parse).collect();
    if threads.is_empty() {
        println!("FAIL: no PT slices in {}", trace.display());
        return Ok(false);
    }

    let (checked, unchecked): (Vec<&Thread>, Vec<&Thread>) =
        threads.iter().partition(|t| t.has_sched);
    if checked.is_empty() {
        println!("FAIL: no scheduler data for the traced threads (was the system trace recorded?)");
        return Ok(false);
    }
    let mut ok = true;
    let pct = |n: u64, of: u64| 100.0 * n as f64 / of.max(1) as f64;
    for t in &checked {
        let sched_ok = pct(t.running, t.points) >= 99.5;
        let sys_ok = pct(t.in_syscall, t.user_points) <= 0.5;
        ok &= sched_ok && sys_ok;
        if !(sched_ok && sys_ok) {
            println!(
                "FAIL tid {} ({}): {:.3}% of {} slice boundaries inside Running (need >= 99.5%), {:.3}% of {} user ones inside a syscall (need <= 0.5%)",
                t.tid, t.name, pct(t.running, t.points), t.points, pct(t.in_syscall, t.user_points), t.user_points
            );
        }
    }
    let total = |f: fn(&Thread) -> u64| checked.iter().map(|t| f(t)).sum::<u64>();
    let (points, running, user_points, in_syscall) = (
        total(|t| t.points),
        total(|t| t.running),
        total(|t| t.user_points),
        total(|t| t.in_syscall),
    );
    let syscalls = if checked.iter().any(|t| t.has_syscalls) {
        format!(
            "{in_syscall}/{user_points} user ones inside a syscall ({:.3}%)",
            pct(in_syscall, user_points)
        )
    } else {
        "syscalls not recorded (not checked)".to_string()
    };
    println!(
        "{} {} threads: {running}/{points} slice boundaries inside Running ({:.3}%), {syscalls}",
        if ok { "ok  " } else { "FAIL" },
        checked.len(),
        pct(running, points),
    );
    if !unchecked.is_empty() {
        let names: Vec<String> = unchecked
            .iter()
            .map(|t| format!("{} ({})", t.tid, t.name))
            .collect();
        println!("not checked (no scheduler data): {}", names.join(", "));
    }
    Ok(ok)
}

struct Thread {
    tid: i64,
    name: String,
    points: u64,
    running: u64,
    user_points: u64,
    in_syscall: u64,
    has_sched: bool,
    has_syscalls: bool,
}

impl Thread {
    /// One CSV row of the query (the header and other lines do not parse).
    fn parse(line: &str) -> Option<Thread> {
        let f: Vec<&str> = line.split(',').map(|v| v.trim_matches('"')).collect();
        let [tid, name, points, running, user_points, in_syscall, has_sched, has_syscalls] = f[..]
        else {
            return None;
        };
        Some(Thread {
            tid: tid.parse().ok()?,
            name: name.to_string(),
            points: points.parse().ok()?,
            running: running.parse().ok()?,
            user_points: user_points.parse().ok()?,
            in_syscall: in_syscall.parse().ok()?,
            has_sched: has_sched == "1",
            has_syscalls: has_syscalls == "1",
        })
    }
}
