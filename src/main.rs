#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("pt-perfetto needs Linux on x86-64 (Intel PT, perf, libipt)");

mod addrspace;
mod decode;
mod ipt;
mod perf;
mod pipeline;
mod pprof;
mod proto;
mod record;
mod stack;
mod symbols;
mod timing;
mod units;
mod util;
mod verify;
mod writer;
mod x86;

use crate::addrspace::{short_path, AddrSpace};
use crate::stack::{Loss, Sink, Slice, StackBuilder, Trie};
use crate::util::{human_bytes, Result};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "\
pt-perfetto: Intel PT function-call slices merged into a Perfetto trace

usage:
  pt-perfetto record [-o DIR] [--scope user|kernel|both] [--syscalls on|off] [--duration SECS]
                     [--aux SIZE] [--cyc on|off] [--tracebox PATH]
                     (-p PID[,PID..] | -t TID[,TID..] | [-a] [-- COMMAND [ARGS..]])
  pt-perfetto decode DIR [-o OUT.pftrace[.gz]] [--min-dur DUR] [-j THREADS]
  pt-perfetto verify DIR|TRACE.pftrace.gz [--tp trace_processor_shell]

record   traces user code (default), kernel code or both, of the given tasks or, with -a,
         of every task (while COMMAND runs, else until Ctrl-C or --duration). Needs root
         or kernel.perf_event_paranoid <= 0; kernel tracing needs root. Writes DIR
         (default ./pt-trace): pt.data, system.pftrace, clock.txt, vdso.so, saved/
         (as root: copies of binaries that tasks run but that are deleted or in a
         container). The system trace records syscalls unless kernel code is traced
         (which shows them); --syscalls overrides that. Timing is cycle-accurate (CYC
         packets) where the CPU supports it: times between timing packets follow
         execution instead of being spread by instruction count. --cyc off saves trace
         bandwidth, and the risk of overflows that comes with it.
decode   writes OUT (default DIR/trace.pftrace.gz; gzipped if it ends in .gz) and a
         pprof profile (OUT with .pftrace[.gz] replaced by .pb.gz) with exact call
         counts and self time. --min-dur
         drops shorter slices from the trace, not the profile (default 1us; 0 keeps
         all). -j sets decoder threads (default: all cpus).
verify   checks PT slices against sched_switch and (if recorded) syscalls.

exit codes: 0 ok, 1 error, 2 usage, 3 output written but suspicious (see report)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("record") => parse_record(&args[1..]).and_then(|o| record::record(&o).map(|_| 0)),
        Some("decode") => parse_decode(&args[1..]).and_then(|o| run_decode(&o)),
        Some("__run-after") => record::run_after(&args[1..]).map(|_| 0),
        Some("verify") => parse_verify(&args[1..]).and_then(|(t, tp)| {
            Ok(if verify::verify(&t, tp.as_deref())? {
                0
            } else {
                3
            })
        }),
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            Ok(0)
        }
        _ => Err(util::Error(String::new())),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) if e.0.is_empty() || e.0.starts_with("usage:") => {
            eprintln!("{}\n\n{USAGE}", e.0);
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// Minimal flag parser: `--flag value`, `-f value`, positionals, and `--`.
struct Args<'a> {
    rest: std::slice::Iter<'a, String>,
}

impl<'a> Args<'a> {
    fn new(args: &'a [String]) -> Self {
        Args { rest: args.iter() }
    }
    fn next(&mut self) -> Option<&'a str> {
        self.rest.next().map(String::as_str)
    }
    fn value(&mut self, flag: &str) -> Result<&'a str> {
        self.next()
            .ok_or_else(|| util::Error(format!("usage: {flag} needs a value")))
    }
    fn number<T: std::str::FromStr>(&mut self, flag: &str) -> Result<T> {
        let v = self.value(flag)?;
        v.parse()
            .map_err(|_| util::Error(format!("usage: {flag}: not a number: {v}")))
    }
    fn remaining(&mut self) -> Vec<String> {
        self.rest.by_ref().cloned().collect()
    }
}

fn parse_record(args: &[String]) -> Result<record::Options> {
    let mut a = Args::new(args);
    let mut out = PathBuf::from("pt-trace");
    let (mut target, mut duration, mut aux, mut tracebox) = (None, None, "64M".to_string(), None);
    let (mut scope, mut system_wide, mut syscalls) = (record::Scope::User, false, None);
    let mut cyc = None;
    while let Some(arg) = a.next() {
        match arg {
            "-o" => out = a.value(arg)?.into(),
            "-p" => target = Some(record::Target::Pids(a.value(arg)?.into())),
            "-t" => target = Some(record::Target::Tids(a.value(arg)?.into())),
            "--duration" => {
                let secs: f64 = a.number(arg)?;
                if !(secs.is_finite() && secs > 0.0) {
                    bail!("usage: --duration: want a positive number of seconds, got {secs}");
                }
                duration = Some(secs);
            }
            "--aux" => aux = a.value(arg)?.into(),
            "--tracebox" => tracebox = Some(a.value(arg)?.into()),
            "--scope" => {
                let v = a.value(arg)?;
                scope = record::Scope::parse(v).ok_or_else(|| {
                    util::Error(format!(
                        "usage: --scope: want user, kernel or both, got {v}"
                    ))
                })?;
            }
            "--syscalls" => {
                syscalls = Some(match a.value(arg)? {
                    "on" => true,
                    "off" => false,
                    v => bail!("usage: --syscalls: want on or off, got {v}"),
                })
            }
            "-a" => system_wide = true,
            "--cyc" => {
                cyc = Some(match a.value(arg)? {
                    "on" => true,
                    "off" => false,
                    v => bail!("usage: --cyc: want on or off, got {v}"),
                })
            }
            "--" => target = Some(record::Target::Command(a.remaining())),
            _ => bail!("usage: unknown argument {arg}"),
        }
    }
    let target = match target {
        Some(record::Target::Command(c)) if c.is_empty() => bail!("usage: nothing after --"),
        Some(record::Target::Pids(_) | record::Target::Tids(_)) if system_wide => {
            bail!("usage: -a traces every task; it does not combine with -p or -t")
        }
        Some(t) => t,
        None if system_wide => record::Target::All,
        None => bail!("usage: say what to trace: -a, -p, -t or -- COMMAND"),
    };
    Ok(record::Options {
        out,
        target,
        duration,
        aux_size: aux,
        tracebox,
        scope,
        system_wide,
        syscalls: syscalls.unwrap_or(!scope.traces_kernel()),
        cyc,
    })
}

struct DecodeOptions {
    dir: PathBuf,
    out: PathBuf,
    min_dur: u64,
    threads: usize,
}

/// Units of PT data decoded independently: big enough that per-unit setup is
/// noise, small enough that all cpus get work and buffered output stays small.
const UNIT_BYTES: usize = 1 << 20;

/// "0", "500ns", "2us", "1ms", "1s" -> nanoseconds.
fn parse_duration(flag: &str, v: &str) -> Result<u64> {
    let split = v.find(|c: char| !c.is_ascii_digit()).unwrap_or(v.len());
    let (num, unit) = v.split_at(split);
    let scale = match unit {
        "ns" => 1,
        "us" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "" if num == "0" => 0,
        _ => bail!("usage: {flag}: want a duration like 2us, got {v}"),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| util::Error(format!("usage: {flag}: want a duration like 2us, got {v}")))?;
    n.checked_mul(scale)
        .ok_or_else(|| util::Error(format!("usage: {flag}: too large: {v}")))
}

fn parse_decode(args: &[String]) -> Result<DecodeOptions> {
    let mut a = Args::new(args);
    let (mut dir, mut out, mut min_dur) = (None, None, 1_000);
    let mut threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    while let Some(arg) = a.next() {
        match arg {
            "-o" => out = Some(PathBuf::from(a.value(arg)?)),
            "--min-dur" => min_dur = parse_duration(arg, a.value(arg)?)?,
            "-j" => threads = a.number::<usize>(arg)?.max(1),
            _ if !arg.starts_with('-') && dir.is_none() => dir = Some(PathBuf::from(arg)),
            _ => bail!("usage: unknown argument {arg}"),
        }
    }
    let Some(dir) = dir else {
        bail!("usage: decode needs the record directory")
    };
    let out = out.unwrap_or_else(|| dir.join("trace.pftrace.gz"));
    Ok(DecodeOptions {
        dir,
        out,
        min_dur,
        threads,
    })
}

fn parse_verify(args: &[String]) -> Result<(PathBuf, Option<PathBuf>)> {
    let mut a = Args::new(args);
    let (mut trace, mut tp) = (None, None);
    while let Some(arg) = a.next() {
        match arg {
            "--tp" => tp = Some(PathBuf::from(a.value(arg)?)),
            _ if !arg.starts_with('-') && trace.is_none() => trace = Some(PathBuf::from(arg)),
            _ => bail!("usage: unknown argument {arg}"),
        }
    }
    match trace {
        Some(t) => Ok((t, tp)),
        None => bail!("usage: verify needs a trace file"),
    }
}

/// Sends every slice to the profile (unfiltered) and, in batches, to the
/// trace writer's thread.
struct Sinks {
    batch: Vec<writer::Event>,
    trace: std::sync::mpsc::SyncSender<Vec<writer::Event>>,
    profile: pprof::ProfileSink,
}

const EVENT_BATCH: usize = 64 * 1024;

impl Sinks {
    fn send(&mut self, e: writer::Event) {
        self.batch.push(e);
        if self.batch.len() == EVENT_BATCH {
            self.flush();
        }
    }
    fn flush(&mut self) {
        let batch = std::mem::replace(&mut self.batch, Vec::with_capacity(EVENT_BATCH));
        // The writer only stops early on a panic, which is reported at join.
        let _ = self.trace.send(batch);
    }
}

impl Sink for Sinks {
    fn begin(&mut self, tid: i32, func: addrspace::FuncKey, ts: u64) {
        self.send(writer::Event::Begin(tid, func, ts));
    }
    fn slice(&mut self, s: &Slice) {
        self.send(writer::Event::Slice(*s));
        self.profile.slice(s);
    }
    fn loss(&mut self, tid: i32, begin: u64, end: u64, loss: Loss) {
        self.send(writer::Event::Loss(tid, begin, end, loss));
    }
}

/// Loss marks for perf's LOST records (sideband records it dropped), at
/// their time (perf clock, converted by `ns`) on their cpu. Records without a
/// time cannot be placed; the report still counts them.
fn lost_records<'a>(
    perf: &'a perf::PerfData,
    ns: impl Fn(u64) -> u64 + 'a,
) -> impl Iterator<Item = stack::LossMark> + 'a {
    perf.records.iter().filter_map(move |r| match r.event {
        perf::Event::Lost { count } if r.id.time != 0 => {
            let at = ns(r.id.time);
            Some(stack::LossMark {
                begin: at,
                end: at,
                tid: None,
                cpu: Some(r.id.cpu as i32),
                loss: stack::Loss::RecordsLost(count),
            })
        }
        _ => None,
    })
}

fn run_decode(o: &DecodeOptions) -> Result<u8> {
    let t0 = Instant::now();
    let perf = perf::PerfData::open(&o.dir.join("pt.data"))?;
    let clock = timing::Clock::load(&o.dir.join("clock.txt"))?;
    let space = AddrSpace::build(&perf, &o.dir);
    let Some(time_conv) = perf.time_conv else {
        bail!("pt.data has no TIME_CONV record (perf too old?)")
    };
    if perf.mtc_freq().is_none() {
        bail!("pt.data has no intel_pt event (AUXTRACE_INFO and attrs do not match)");
    }
    // Per-task tracing stops at every context switch, and perf's AUX records
    // say whose data each byte range is. System-wide tracing does not stop:
    // tasks come from the switch records, and inside traced kernel code from
    // where the switch happens.
    let system_wide = std::fs::read_to_string(o.dir.join(record::META))
        .is_ok_and(|m| m.lines().any(|l| l == record::META_SYSTEM_WIDE));
    let owners = if system_wide {
        units::Owners::default()
    } else {
        units::Owners::new(&perf)
    };
    let switch_ip = if system_wide {
        space.kernel_symbol("__switch_to")
    } else {
        None
    };
    let switches = decode::Switches::new(&perf);
    let cx = decode::Context {
        perf: &perf,
        space: &space,
        owners: &owners,
        switches: &switches,
        params: decode::params(&perf),
        time_conv,
        clock,
        switch_ip,
    };
    // Tests shrink units to put many boundaries in a small trace.
    let unit_bytes = std::env::var("PT_PERFETTO_UNIT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(UNIT_BYTES);
    let streams = units::units(&perf, &owners, unit_bytes);
    if streams.is_empty() {
        bail!("no Intel PT data in {}", o.dir.display());
    }
    let system = o.dir.join("system.pftrace");
    let system = system.exists().then_some(system.as_path());
    let mut trace = writer::TraceWriter::create(&o.out, system, &space, o.min_dur)?;
    let t_read = t0.elapsed();

    // Units decode in parallel; their chunks arrive here merged by time and
    // call stacks are built per thread. The trace is encoded on its own thread.
    let mut trie = Trie::new();
    let mut builders: util::FastMap<i32, StackBuilder> = Default::default();
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<writer::Event>>(4);
    let mut sinks = Sinks {
        batch: Vec::with_capacity(EVENT_BATCH),
        trace: tx,
        profile: pprof::ProfileSink::default(),
    };
    let stack_kernel = space.stack_kernel();
    let (dstats, tstats, sstats, profile) = std::thread::scope(|scope| {
        let trace = &mut trace;
        let writer = scope.spawn(move || rx.iter().flatten().for_each(|e| trace.apply(&e)));
        let (dstats, tstats, marks) = pipeline::decode(&cx, streams, o.threads, |chunk| {
            let b = builders.entry(chunk.tid).or_insert_with(|| {
                let pid = space.pid_of(chunk.tid);
                let execs = space.execs(pid).map(|t| clock.ns(time_conv.ns_to_tsc(t)));
                StackBuilder::new(chunk.tid, stack_kernel.clone()).with_execs(execs.collect())
            });
            for e in &chunk.elements {
                b.push(e, &mut trie, &mut sinks);
            }
        });
        let mut sstats = stack::Stats::default();
        let mut tids: Vec<_> = builders.keys().copied().collect();
        tids.sort_unstable();
        for tid in tids {
            let b = builders.get_mut(&tid).unwrap();
            b.finish(&mut sinks);
            sstats.add(&b.stats);
        }
        for m in marks
            .into_iter()
            .chain(lost_records(&perf, |t| clock.ns(time_conv.ns_to_tsc(t))))
        {
            sinks.send(writer::Event::Mark(m));
        }
        sinks.flush();
        let Sinks {
            trace: sender,
            profile,
            ..
        } = sinks;
        drop(sender); // ends the writer's input
        writer.join().expect("trace writer panicked");
        (dstats, tstats, sstats, profile)
    });
    let (slices, dropped_short) = (trace.slices, trace.dropped_short);
    trace.finish()?;
    let profile_path = profile_path(&o.out);
    profile.write(&profile_path, &trie, &space)?;
    let t_total = t0.elapsed();

    let lost_records = perf
        .records
        .iter()
        .map(|r| match r.event {
            perf::Event::Lost { count } => count,
            _ => 0,
        })
        .sum();
    let report = Report {
        space: &space,
        d: &dstats,
        t: &tstats,
        s: &sstats,
        slices,
        dropped_short,
        lost_records,
        system: system.is_some(),
    };
    report.print();
    eprintln!(
        "time: setup {:.2}s, decode+write {:.2}s; peak RSS {}",
        t_read.as_secs_f64(),
        (t_total - t_read).as_secs_f64(),
        human_bytes(peak_rss())
    );
    eprintln!("wrote {} and {}", o.out.display(), profile_path.display());
    let problems = report.problems();
    for p in &problems {
        eprintln!("SUSPICIOUS: {p}");
    }
    Ok(if problems.is_empty() { 0 } else { 3 })
}

/// x.pftrace.gz -> x.pb.gz (only the trace extension is replaced, so
/// a.1.pftrace and a.2.pftrace get different profiles).
fn profile_path(trace: &Path) -> PathBuf {
    let name = trace
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("trace");
    let name = name.strip_suffix(".gz").unwrap_or(name);
    let stem = name.strip_suffix(".pftrace").unwrap_or(name);
    trace.with_file_name(format!("{stem}.pb.gz"))
}

fn peak_rss() -> u64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    ru.ru_maxrss as u64 * 1024
}

struct Report<'a> {
    space: &'a AddrSpace,
    d: &'a decode::Stats,
    t: &'a timing::Stats,
    s: &'a stack::Stats,
    slices: u64,
    dropped_short: u64,
    /// Sideband records (mmaps, switches) perf lost.
    lost_records: u64,
    system: bool,
}

impl Report<'_> {
    fn print(&self) {
        let (d, t, s) = (self.d, self.t, self.s);
        eprintln!(
            "PT data: {} in {} units; {} gaps, {} truncated AUX records, {} skipped to sync",
            human_bytes(d.bytes),
            d.units,
            d.gaps,
            d.truncated,
            human_bytes(d.unsynced_bytes)
        );
        eprintln!("decoded: {} instructions, {} blocks, {} elements, {} runs ({} attributed by switch time ({} of them started after __switch_to), {} switches in kernel code, {} unattributed, {} execs inside a run); {} overflows, {} blocks outside any mapping",
            d.insns, d.blocks, d.elements, d.runs, d.attributed_by_time, d.after_switch, d.switches, d.unattributed_runs, d.execs_in_run, d.overflows, d.unresolved_ips);
        if d.cpu_stops > 0 {
            eprintln!(
                "cpu stopped (time without cycles outside the idle task; SMI or frequency change): {} times, {:.1} us in all",
                d.cpu_stops,
                d.cpu_stopped_ns as f64 / 1e3
            );
        }
        if !d.errors.is_empty() {
            let errs: Vec<String> = d
                .errors
                .iter()
                .map(|(c, n)| format!("{} x{n}", ipt::errstr(*c)))
                .collect();
            eprintln!("decode errors: {}", errs.join(", "));
            let mut sites: Vec<_> = d.error_sites.iter().collect();
            sites.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for ((bin, addr, code), n) in sites.into_iter().take(20) {
                let path = self
                    .space
                    .binaries
                    .get(*bin as usize)
                    .map_or("?", |b| short_path(&b.path));
                eprintln!("  {path}+{addr:#x}: {} x{n}", ipt::errstr(*code));
            }
        }
        eprintln!("timing: {} stale after restart, {} unanchored groups, {} untimed runs, {} clamped (max {} ns)",
            t.stale, t.unanchored, t.untimed, t.clamped, t.max_clamp_ns);
        eprintln!("stacks: returns by address {} / by function {} / as jump {} / from signal handlers {}; callers adopted {}; tail calls {}; jumps into callers {}; out-of-order times {}",
            s.ret_by_addr, s.ret_by_func, s.ret_as_jump, s.async_returns, s.callers_adopted, s.tail_calls, s.jumps_into_caller, s.backward_ts);
        eprintln!("resumes (after a restart, or a kernel return elsewhere): in place {}, deeper {}, elsewhere {}, in the scheduler {}; out-of-view traps {}; losses {} (returns into lost callers {})",
            s.resumed_in_place, s.resumed_deeper, s.resumed_elsewhere, s.kernel_switches, s.out_of_view_traps, s.losses, s.ret_into_lost);
        eprintln!(
            "slices: {} written, {} shorter than --min-dur dropped",
            self.slices, self.dropped_short
        );
        let unsymbolized: Vec<&str> = self
            .space
            .binaries
            .iter()
            .filter(|b| b.data.is_some() && b.symbols.is_empty())
            .map(|b| short_path(&b.path))
            .collect();
        if !unsymbolized.is_empty() {
            eprintln!("no symbols: {}", unsymbolized.join(", "));
        }
        for p in &self.space.problems {
            eprintln!("warning: {p}");
        }
        if !self.system {
            eprintln!("warning: no system.pftrace; output has PT slices only");
        }
    }

    /// Reasons the output should not be trusted blindly (exit code 3).
    fn problems(&self) -> Vec<String> {
        let (d, t) = (self.d, self.t);
        let mut p = vec![];
        if self.slices == 0 {
            p.push("no slices written".into());
        }
        let errors: u64 = d.errors.values().sum();
        if errors > 0 {
            p.push(format!("{errors} decode errors"));
        }
        if d.overflows > 0 || d.truncated > 0 || d.gaps > 0 {
            p.push(format!(
                "trace data lost: {} overflows, {} truncated AUX records, {} gaps",
                d.overflows, d.truncated, d.gaps
            ));
        }
        if self.lost_records > 0 {
            p.push(format!(
                "perf lost {} sideband records (mmaps, switches, AUX ranges)",
                self.lost_records
            ));
        }
        if d.unattributed_runs > 0 {
            p.push(format!(
                "{} runs could not be attributed to a thread",
                d.unattributed_runs
            ));
        }
        if t.untimed > 0 {
            p.push(format!("{} runs without timing", t.untimed));
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        let ns = |v: &str| parse_duration("--min-dur", v).ok();
        assert_eq!(ns("0"), Some(0));
        assert_eq!(ns("500ns"), Some(500));
        assert_eq!(ns("2us"), Some(2_000));
        assert_eq!(ns("3ms"), Some(3_000_000));
        assert_eq!(ns("1s"), Some(1_000_000_000));
        for bad in [
            "",
            "5",
            "us",
            "1.5us",
            "2h",
            "-1us",
            "99999999999999999999s",
        ] {
            assert_eq!(ns(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn profile_replaces_only_the_trace_extension() {
        let profile = |t: &str| profile_path(Path::new(t));
        assert_eq!(profile("d/trace.pftrace.gz"), Path::new("d/trace.pb.gz"));
        assert_eq!(profile("d/a.1.pftrace"), Path::new("d/a.1.pb.gz"));
        assert_eq!(profile("other"), Path::new("other.pb.gz"));
    }
}
