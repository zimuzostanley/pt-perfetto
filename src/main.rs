mod addrspace;
mod decode;
mod ipt;
mod perf;
mod pprof;
mod proto;
mod record;
mod stack;
mod symbols;
mod timing;
mod util;
mod verify;
mod writer;
mod x86;

use crate::addrspace::{short_path, AddrSpace};
use crate::stack::{Loss, Sink, Slice, StackBuilder, Trie};
use crate::util::{human_bytes, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{sync_channel, Receiver};
use std::time::Instant;

const USAGE: &str = "\
pt-perfetto: Intel PT function-call slices merged into a Perfetto trace

usage:
  pt-perfetto record [-o DIR] [--duration SECS] [--aux SIZE] [--tracebox PATH]
                     (-p PID[,PID..] | -t TID[,TID..] | -- COMMAND [ARGS..])
  pt-perfetto decode DIR [-o OUT.pftrace.gz] [--min-dur NS]
  pt-perfetto verify DIR|TRACE.pftrace.gz [--tp trace_processor_shell]

record   needs root. Writes DIR (default ./pt-trace): pt.data, system.pftrace, clock.txt, vdso.so
decode   writes OUT (default DIR/trace.pftrace.gz) and a pprof profile next to it (.pb.gz)
         with exact call counts and self time. --min-dur drops short slices from the
         trace only (default 0).
verify   checks PT slices against sched_switch and syscalls.

exit codes: 0 ok, 1 error, 2 usage, 3 output written but suspicious (see report)";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("record") => parse_record(&args[1..]).and_then(|o| record::record(&o).map(|_| 0)),
        Some("decode") => parse_decode(&args[1..]).and_then(|o| run_decode(&o)),
        Some("__run-after") => record::run_after(&args[1..]).map(|_| 0),
        Some("verify") => parse_verify(&args[1..]).and_then(|(t, tp)| Ok(if verify::verify(&t, tp.as_deref())? { 0 } else { 3 })),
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
        self.next().ok_or_else(|| util::Error(format!("usage: {flag} needs a value")))
    }
    fn number<T: std::str::FromStr>(&mut self, flag: &str) -> Result<T> {
        let v = self.value(flag)?;
        v.parse().map_err(|_| util::Error(format!("usage: {flag}: not a number: {v}")))
    }
    fn remaining(&mut self) -> Vec<String> {
        self.rest.by_ref().cloned().collect()
    }
}

fn parse_record(args: &[String]) -> Result<record::Options> {
    let mut a = Args::new(args);
    let mut out = PathBuf::from("pt-trace");
    let (mut target, mut duration, mut aux, mut tracebox) = (None, None, "64M".to_string(), None);
    while let Some(arg) = a.next() {
        match arg {
            "-o" => out = a.value(arg)?.into(),
            "-p" => target = Some(record::Target::Pids(a.value(arg)?.into())),
            "-t" => target = Some(record::Target::Tids(a.value(arg)?.into())),
            "--duration" => duration = Some(a.number(arg)?),
            "--aux" => aux = a.value(arg)?.into(),
            "--tracebox" => tracebox = Some(a.value(arg)?.into()),
            "--" => target = Some(record::Target::Command(a.remaining())),
            _ => bail!("usage: unknown argument {arg}"),
        }
    }
    let target = match target {
        Some(record::Target::Command(c)) if c.is_empty() => bail!("usage: nothing after --"),
        Some(t) => t,
        None => bail!("usage: say what to trace: -p, -t or -- COMMAND"),
    };
    Ok(record::Options { out, target, duration, aux_size: aux, tracebox })
}

struct DecodeOptions {
    dir: PathBuf,
    out: PathBuf,
    min_dur: u64,
}

fn parse_decode(args: &[String]) -> Result<DecodeOptions> {
    let mut a = Args::new(args);
    let (mut dir, mut out, mut min_dur) = (None, None, 0);
    while let Some(arg) = a.next() {
        match arg {
            "-o" => out = Some(PathBuf::from(a.value(arg)?)),
            "--min-dur" => min_dur = a.number(arg)?,
            _ if !arg.starts_with('-') && dir.is_none() => dir = Some(PathBuf::from(arg)),
            _ => bail!("usage: unknown argument {arg}"),
        }
    }
    let Some(dir) = dir else { bail!("usage: decode needs the record directory") };
    let out = out.unwrap_or_else(|| dir.join("trace.pftrace.gz"));
    Ok(DecodeOptions { dir, out, min_dur })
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

/// Sends every slice to the trace (filtered) and the profile (unfiltered).
struct Sinks<'a> {
    trace: writer::TraceWriter<'a>,
    profile: pprof::ProfileSink,
}

impl Sink for Sinks<'_> {
    fn begin(&mut self, tid: i32, func: addrspace::FuncKey, ts: u64) {
        self.trace.begin(tid, func, ts);
    }
    fn slice(&mut self, s: &Slice) {
        self.trace.slice(s);
        self.profile.slice(s);
    }
    fn loss(&mut self, tid: i32, ts: u64, loss: Loss) {
        self.trace.loss(tid, ts, loss);
    }
}

fn run_decode(o: &DecodeOptions) -> Result<u8> {
    let t0 = Instant::now();
    let perf = perf::PerfData::open(&o.dir.join("pt.data"))?;
    let clock = timing::Clock::load(&o.dir.join("clock.txt"))?;
    let space = AddrSpace::build(&perf, &o.dir);
    // A rebuilt workload cannot be decoded. Our own launcher only runs until
    // it execs the workload, so a rebuilt pt-perfetto does not matter.
    let me = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).map(|p| p.display().to_string());
    let changed: Vec<&String> = space
        .problems
        .iter()
        .filter(|p| p.contains("changed since recording") && !me.as_ref().is_some_and(|me| p.starts_with(me.as_str())))
        .collect();
    if !changed.is_empty() {
        bail!("cannot decode: {}", changed.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; "));
    }
    let Some(time_conv) = perf.time_conv else { bail!("pt.data has no TIME_CONV record (perf too old?)") };
    let switches = decode::Switches::new(&perf);
    let cx = decode::Context {
        perf: &perf,
        space: &space,
        switches: &switches,
        params: decode::params(&perf),
        time_conv,
        clock,
        scratch_dir: o.dir.clone(),
    };
    let streams = decode::streams(&perf);
    if streams.is_empty() {
        bail!("no Intel PT data in {}", o.dir.display());
    }
    let system = o.dir.join("system.pftrace");
    let system = system.exists().then_some(system.as_path());
    let mut sinks = Sinks { trace: writer::TraceWriter::create(&o.out, system, &space, o.min_dur)?, profile: pprof::ProfileSink::default() };
    let t_read = t0.elapsed();

    // One decoder thread per cpu stream sends timed chunks through a small
    // bounded channel; this thread merges them by time (a thread runs on one
    // cpu at a time, so its chunks come out in execution order) and builds
    // call stacks. Memory stays bounded however long the trace is.
    let mut trie = Trie::new();
    let mut builders: HashMap<i32, StackBuilder> = HashMap::new();
    let (mut dstats, mut tstats) = (decode::Stats::default(), timing::Stats::default());
    std::thread::scope(|scope| {
        let mut workers = vec![];
        let mut heads: Vec<(Receiver<decode::Chunk>, Option<decode::Chunk>)> = vec![];
        for stream in &streams {
            let (tx, rx) = sync_channel(4);
            let cx = &cx;
            workers.push(scope.spawn(move || decode::Worker::new(cx).decode(stream, tx)));
            heads.push((rx, None));
        }
        loop {
            for (rx, head) in heads.iter_mut() {
                if head.is_none() {
                    *head = rx.recv().ok(); // None once the stream is done
                }
            }
            let next = heads
                .iter_mut()
                .filter_map(|(_, h)| h.as_ref().map(|c| (c.elements.first().map_or(0, |e| e.ts), c.cpu)).zip(Some(h)))
                .min_by_key(|(key, _)| *key)
                .and_then(|(_, h)| h.take());
            let Some(chunk) = next else { break };
            let b = builders.entry(chunk.tid).or_insert_with(|| StackBuilder::new(chunk.tid));
            for e in &chunk.elements {
                b.push(e, &mut trie, &mut sinks);
            }
        }
        for w in workers {
            let (d, t) = w.join().expect("decoder thread panicked");
            dstats.add(&d);
            tstats.add(&t);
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
    let (slices, dropped_short) = (sinks.trace.slices, sinks.trace.dropped_short);
    sinks.trace.finish()?;
    let profile_path = profile_path(&o.out);
    sinks.profile.write(&profile_path, &trie, &space)?;
    let t_total = t0.elapsed();

    let report = Report { space: &space, d: &dstats, t: &tstats, s: &sstats, slices, dropped_short, system: system.is_some() };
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

fn profile_path(trace: &Path) -> PathBuf {
    let name = trace.file_name().and_then(|n| n.to_str()).unwrap_or("trace");
    let stem = name.split('.').next().unwrap_or(name);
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
    system: bool,
}

impl Report<'_> {
    fn print(&self) {
        let (d, t, s) = (self.d, self.t, self.s);
        eprintln!("PT data: {} in {} cpu streams; {} gaps, {} truncated AUX records, {} skipped to sync",
            human_bytes(d.bytes), d.streams, d.gaps, d.truncated, human_bytes(d.unsynced_bytes));
        eprintln!("decoded: {} instructions, {} blocks, {} elements, {} runs ({} unattributed); {} overflows",
            d.insns, d.blocks, d.elements, d.runs, d.unattributed_runs, d.overflows);
        if !d.errors.is_empty() {
            let errs: Vec<String> = d.errors.iter().map(|(c, n)| format!("{} x{n}", ipt::errstr(*c))).collect();
            eprintln!("decode errors: {}", errs.join(", "));
            let mut sites: Vec<_> = d.error_sites.iter().collect();
            sites.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for ((bin, addr, code), n) in sites.into_iter().take(20) {
                let path = self.space.binaries.get(*bin as usize).map_or("?", |b| short_path(&b.path));
                eprintln!("  {path}+{addr:#x}: {} x{n}", ipt::errstr(*code));
            }
        }
        eprintln!("timing: {} stale after restart, {} unanchored groups, {} untimed streams, {} clamped (max {} ns)",
            t.stale, t.unanchored, t.untimed, t.clamped, t.max_clamp_ns);
        eprintln!("stacks: returns by address {} / by function {} / as jump {}; callers adopted {}; tail calls {}",
            s.ret_by_addr, s.ret_by_func, s.ret_as_jump, s.callers_adopted, s.tail_calls);
        eprintln!("restarts: resumed in place {}, deeper {}, elsewhere {}; out-of-view traps {}; losses {} (returns into lost callers {})",
            s.resumed_in_place, s.resumed_deeper, s.resumed_elsewhere, s.out_of_view_traps, s.losses, s.ret_into_lost);
        eprintln!("slices: {} written, {} shorter than --min-dur dropped", self.slices, self.dropped_short);
        let unsymbolized: Vec<&str> =
            self.space.binaries.iter().filter(|b| b.data.is_some() && b.symbols.is_empty()).map(|b| short_path(&b.path)).collect();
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
            p.push(format!("trace data lost: {} overflows, {} truncated AUX records, {} gaps", d.overflows, d.truncated, d.gaps));
        }
        if d.unattributed_runs > 0 {
            p.push(format!("{} runs could not be attributed to a thread", d.unattributed_runs));
        }
        if t.untimed > 0 {
            p.push(format!("{} streams without timing", t.untimed));
        }
        p
    }
}
