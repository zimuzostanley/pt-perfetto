//! Independent checks of a merged trace against the kernel's own record of
//! what ran when, using trace_processor_shell.

use crate::bail;
use crate::util::{Context, Result};
use crate::writer::CATEGORY;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Every PT slice boundary must lie inside a Running interval of its thread
/// (from sched_switch), and outside that thread's syscalls (user code cannot
/// run during a syscall).
fn query() -> String {
    format!(
        r#"
INCLUDE PERFETTO MODULE intervals.intersect;

CREATE PERFETTO TABLE _pt_points AS
SELECT row_number() OVER () AS id, ts, 1 AS dur, utid FROM (
  SELECT s.ts AS ts, t.utid FROM slice s JOIN thread_track t ON s.track_id = t.id WHERE s.category = '{CATEGORY}'
  UNION ALL
  SELECT s.ts + max(s.dur, 1) - 1, t.utid FROM slice s JOIN thread_track t ON s.track_id = t.id WHERE s.category = '{CATEGORY}'
)
-- Only threads the scheduler data knows about.
WHERE utid IN (SELECT DISTINCT utid FROM thread_state);

CREATE PERFETTO TABLE _running AS
SELECT id, ts, dur, utid FROM thread_state WHERE state = 'Running' AND dur > 0;

CREATE PERFETTO TABLE _syscalls AS
SELECT s.id, s.ts + 1 AS ts, s.dur - 2 AS dur, t.utid
FROM slice s JOIN thread_track t ON s.track_id = t.id
WHERE s.name GLOB 'sys_*' AND s.dur > 2;

SELECT printf('%d %d %d %d %d',
  (SELECT count(*) FROM slice WHERE category = '{CATEGORY}'),
  (SELECT count(*) FROM _pt_points),
  (SELECT count(DISTINCT id_0) FROM _interval_intersect!((_pt_points, _running), (utid))),
  (SELECT count(DISTINCT id_0) FROM _interval_intersect!((_pt_points, _syscalls), (utid))),
  (SELECT count(*) FROM _syscalls)) AS result;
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
    let trace = if trace.is_dir() { in_dir.as_path() } else { trace };
    let Some(tp) = find_trace_processor(tp) else {
        bail!("trace_processor_shell not found (use --tp or $TRACE_PROCESSOR)");
    };
    let sql = std::env::temp_dir().join(format!("pt-perfetto-verify-{}.sql", std::process::id()));
    std::fs::write(&sql, query())?;
    let out = Command::new(&tp).arg("-q").arg(&sql).arg(trace).output().context(|| format!("run {}", tp.display()));
    let _ = std::fs::remove_file(&sql);
    let out = out?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = stdout.lines().rev().map(|l| l.trim().trim_matches('"')).find(|l| l.split(' ').count() == 5);
    let Some(nums) = line.map(|l| l.split(' ').filter_map(|v| v.parse::<u64>().ok()).collect::<Vec<_>>()) else {
        bail!("unexpected trace_processor output:\n{stdout}\n{}", String::from_utf8_lossy(&out.stderr));
    };
    let [slices, points, running, in_syscall, syscalls] = nums[..] else { bail!("unexpected trace_processor output: {stdout}") };

    if slices == 0 {
        println!("FAIL: no PT slices in {}", trace.display());
        return Ok(false);
    }
    if points == 0 {
        println!("FAIL: no scheduler data for the traced threads (was the system trace recorded?)");
        return Ok(false);
    }
    let pct = |n: u64| 100.0 * n as f64 / points as f64;
    let sched_ok = pct(running) >= 99.5;
    println!(
        "{} scheduler: {running}/{points} slice boundaries inside Running ({:.3}%, need >= 99.5%)",
        if sched_ok { "ok  " } else { "FAIL" },
        pct(running)
    );
    let sys_ok = syscalls == 0 || pct(in_syscall) <= 0.5;
    if syscalls == 0 {
        println!("skip syscalls: no syscall slices in the trace");
    } else {
        println!(
            "{} syscalls: {in_syscall}/{points} slice boundaries inside a syscall of their thread ({:.3}%, need <= 0.5%)",
            if sys_ok { "ok  " } else { "FAIL" },
            pct(in_syscall)
        );
    }
    Ok(sched_ok && sys_ok)
}
