//! `record`: Intel PT via perf, a companion Perfetto system trace, and the
//! side files decode needs (clock samples, vdso).

use crate::bail;
use crate::util::{Context, Result};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub enum Target {
    /// Launch this command (as the invoking user) and trace it from exec;
    /// with `system_wide`, trace everything while it runs.
    Command(Vec<String>),
    Pids(String),
    Tids(String),
    /// Everything, until Ctrl-C or `duration` (`system_wide` is set).
    All,
}

/// Which privilege levels PT traces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Scope {
    User,
    Kernel,
    Both,
}

impl Scope {
    pub fn parse(s: &str) -> Option<Scope> {
        match s {
            "user" => Some(Scope::User),
            "kernel" => Some(Scope::Kernel),
            "both" => Some(Scope::Both),
            _ => None,
        }
    }

    pub fn traces_kernel(self) -> bool {
        self != Scope::User
    }

    pub fn traces_user(self) -> bool {
        self != Scope::Kernel
    }

    /// perf event modifier: user only, kernel only, or (no modifier) both.
    fn modifier(self) -> &'static str {
        match self {
            Scope::User => "u",
            Scope::Kernel => "k",
            Scope::Both => "",
        }
    }
}

pub struct Options {
    pub out: PathBuf,
    pub target: Target,
    pub scope: Scope,
    /// Per-cpu tracing of every task (perf -a).
    pub system_wide: bool,
    /// Syscalls in the system trace. Kernel tracing shows them itself.
    pub syscalls: bool,
    /// Cycle-accurate timing (CYC packets); by default on where supported.
    pub cyc: Option<bool>,
    pub duration: Option<f64>,
    /// AUX buffer per cpu, in perf's size syntax (e.g. "64M").
    pub aux_size: String,
    pub tracebox: Option<PathBuf>,
}

/// PT config: MTC + TSC timing, with return compression (a return to the
/// address after its call is one TNT bit; the CPU forgets its calls at each
/// PSB, so a gap cannot desync the decoder for long). With `cyc`, also CYC packets
/// (cycle counts) between MTCs, so the time between MTCs follows execution
/// (stalls included) rather than being spread by instruction count; they add
/// trace bandwidth, and so risk of overflows.
fn pt_config(scope: Scope, cyc: bool) -> String {
    format!(
        "intel_pt/cyc={},mtc=1,mtc_period=3,tsc=1/{}",
        cyc as u8,
        scope.modifier()
    )
}

/// The record directory's description of how it was recorded, for decode.
pub const META: &str = "meta.txt";
pub const META_SYSTEM_WIDE: &str = "system-wide: yes";
/// Copies of binaries that traced tasks run but that are not at their path
/// (see `save_unreachable`).
pub const SAVED_DIR: &str = "saved";

pub fn record(opts: &Options) -> Result<()> {
    preflight(opts)?;
    let cyc = match (opts.cyc, pt_cap("psb_cyc")) {
        (Some(true), false) => {
            bail!("--cyc on: this CPU's Intel PT has no cycle-accurate mode (CYC packets)")
        }
        (None, false) => {
            eprintln!(
                "note: this CPU's Intel PT has no CYC packets; timing between MTCs is interpolated"
            );
            false
        }
        (cyc, supported) => cyc.unwrap_or(supported),
    };
    fs::create_dir_all(&opts.out).context(|| format!("create {}", opts.out.display()))?;
    let dir = &opts.out;

    let mut clock = sample_clock();
    dump_vdso(&dir.join("vdso.so"))?;
    if opts.scope.traces_user() {
        save_unreachable(&dir.join(SAVED_DIR), &opts.target, opts.system_wide);
    }
    let tracebox = match find_tracebox(opts.tracebox.as_deref()) {
        Some(path) => Some(start_tracebox(&path, dir, opts.syscalls)?),
        None => {
            eprintln!(
                "warning: tracebox not found (use --tracebox); recording without a system trace"
            );
            None
        }
    };

    let result = run_perf(opts, cyc);

    clock.extend(sample_clock());
    if let Some(tb) = tracebox {
        stop(tb, "tracebox");
    }
    let clock_txt = clock.iter().fold(String::new(), |mut s, (t, n)| {
        let _ = writeln!(s, "{t} {n}");
        s
    });
    write_file(&dir.join("clock.txt"), clock_txt)?;
    let mut meta = format!(
        "args: {}\nscope: {:?}\ncyc: {}\n",
        std::env::args().collect::<Vec<_>>().join(" "),
        opts.scope,
        if cyc { "on" } else { "off" }
    );
    if opts.system_wide {
        meta += META_SYSTEM_WIDE;
        meta += "\n";
    }
    write_file(&dir.join(META), meta)?;
    give_to_invoking_user(dir);
    result?;
    eprintln!(
        "recorded to {}; next: pt-perfetto decode {}",
        dir.display(),
        dir.display()
    );
    Ok(())
}

fn preflight(opts: &Options) -> Result<()> {
    if !Path::new("/sys/bus/event_source/devices/intel_pt").exists() {
        bail!("this CPU or kernel has no intel_pt PMU");
    }
    let root = unsafe { libc::geteuid() } == 0;
    if opts.scope.traces_kernel() && !root {
        bail!("kernel tracing needs root (sudo): decoding needs a copy of the kernel's code from /proc/kcore");
    }
    let paranoid: i32 = fs::read_to_string("/proc/sys/kernel/perf_event_paranoid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(2);
    if !root && paranoid > 0 {
        bail!("needs root (sudo) or kernel.perf_event_paranoid <= 0 (it is {paranoid})");
    }
    Ok(())
}

/// Whether the Intel PT PMU has capability `cap`.
fn pt_cap(cap: &str) -> bool {
    fs::read_to_string(format!("/sys/bus/event_source/devices/intel_pt/caps/{cap}"))
        .is_ok_and(|v| v.trim() == "1")
}

fn perf_command(opts: &Options, cyc: bool) -> Command {
    let mut perf = Command::new("perf");
    // Build-ids in the mmap records identify every mapped file exactly.
    perf.args(["record", "-q", "-N", "--buildid-mmap", "-e"])
        .arg(pt_config(opts.scope, cyc))
        .arg("-m")
        .arg(format!(",{}", opts.aux_size))
        .arg("-o")
        .arg(opts.out.join("pt.data"));
    if opts.scope.traces_kernel() {
        // Copies the kernel's code and symbols (pt.data becomes a directory).
        perf.arg("--kcore");
    }
    if opts.system_wide {
        perf.arg("-a");
    }
    perf
}

fn run_perf(opts: &Options, cyc: bool) -> Result<()> {
    let mut perf = perf_command(opts, cyc);
    match &opts.target {
        Target::Pids(p) => {
            perf.args(["-p", p]);
        }
        Target::Tids(t) => {
            perf.args(["-t", t]);
        }
        Target::Command(cmd) => return run_command(opts, perf, cmd),
        Target::All => {}
    }
    // Ctrl-C reaches perf through the process group; we wait for it to finish.
    let child = perf.spawn().context(|| "run perf".to_string())?;
    let _guard = IgnoreSigint::new();
    finish_perf(child, opts.duration)
}

/// Starts the workload stopped at a barrier, attaches perf, enables PT, and
/// only then lets the workload exec, so tracing covers it from the first
/// instruction.
fn run_command(opts: &Options, perf: Command, cmd: &[String]) -> Result<()> {
    let (barrier_r, barrier_w) = pipe()?;
    let barrier_fd = barrier_r.as_raw_fd();
    let (uid, gid) = invoking_user();
    // spawn() returns only after exec, so the waiting happens in a helper
    // (`__run-after`) that execs the real command once released.
    let mut workload = Command::new(std::env::current_exe()?);
    workload
        .arg("__run-after")
        .arg(barrier_fd.to_string())
        .arg("--")
        .args(cmd);
    unsafe {
        workload.pre_exec(move || {
            // Keep the read end across exec; the write end stays close-on-exec.
            libc::fcntl(barrier_fd, libc::F_SETFD, 0);
            if libc::getuid() == 0
                && uid != 0
                && (libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(gid) != 0
                    || libc::setuid(uid) != 0)
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = workload.spawn().context(|| format!("run {}", cmd[0]))?;
    drop(barrier_r);

    let traced = start_perf(opts, perf, child.id());
    // Release the workload only if tracing is on; closing the barrier without
    // writing makes it exit instead of running untraced.
    let mut barrier = fs::File::from(barrier_w);
    if traced.is_ok() {
        let _ = barrier.write_all(b"g");
    }
    drop(barrier);
    let perf_child = match traced {
        Ok(p) => p,
        Err(e) => {
            let _ = child.wait();
            return Err(e);
        }
    };
    let _guard = IgnoreSigint::new();

    if let Some(secs) = opts.duration {
        if !wait_until(&mut child, Instant::now() + Duration::from_secs_f64(secs))? {
            eprintln!(
                "stopping tracing after {secs}s; {} (pid {}) keeps running",
                cmd[0],
                child.id()
            );
            return stop_perf(perf_child);
        }
    }
    let status = child.wait()?;
    if !status.success() {
        eprintln!("warning: {} exited with {status}", cmd[0]);
    }
    stop_perf(perf_child)
}

/// Starts perf (disabled, attached to `pid` unless system-wide) and enables
/// it over a control fifo.
fn start_perf(opts: &Options, mut perf: Command, pid: u32) -> Result<Child> {
    let ctl = opts.out.join("ctl.fifo");
    let ack = opts.out.join("ack.fifo");
    let started = (|| {
        for f in [&ctl, &ack] {
            let _ = fs::remove_file(f);
            let c = std::ffi::CString::new(f.as_os_str().as_encoded_bytes()).unwrap();
            if unsafe { libc::mkfifo(c.as_ptr(), 0o600) } != 0 {
                bail!(
                    "mkfifo {}: {}",
                    f.display(),
                    std::io::Error::last_os_error()
                );
            }
        }
        perf.args(["-D", "-1", "--control"]).arg(format!(
            "fifo:{},{}",
            ctl.display(),
            ack.display()
        ));
        if !opts.system_wide {
            perf.args(["-p", &pid.to_string()]);
        }
        let mut perf_child = perf.spawn().context(|| "run perf".to_string())?;
        if let Err(e) = enable(&mut perf_child, &ctl, &ack) {
            unsafe { libc::kill(perf_child.id() as i32, libc::SIGINT) };
            let _ = perf_child.wait();
            return Err(e);
        }
        Ok(perf_child)
    })();
    let _ = fs::remove_file(&ctl);
    let _ = fs::remove_file(&ack);
    started
}

/// Waits for `child` to exit until `deadline`; returns whether it exited.
fn wait_until(child: &mut Child, deadline: Instant) -> Result<bool> {
    while Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(child.try_wait()?.is_some())
}

/// Sends perf "enable" over its control fifo and waits for the ack, failing
/// (rather than blocking forever) if perf exits first.
fn enable(perf: &mut Child, ctl: &Path, ack: &Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut alive = |what: &str| -> Result<()> {
        if let Some(status) = perf.try_wait()? {
            bail!("perf record exited ({status}) before {what}");
        }
        if Instant::now() > deadline {
            bail!("perf record did not {what} within 30s");
        }
        std::thread::sleep(Duration::from_millis(10));
        Ok(())
    };
    // Non-blocking opens: a write-open fails with ENXIO until perf opens the
    // read end, and reads return 0 until perf writes the ack.
    let mut ctl_w = loop {
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(ctl)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) => alive("opening its control fifo")?,
            Err(e) => bail!("open {}: {e}", ctl.display()),
        }
    };
    let mut ack_r = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(ack)?;
    ctl_w.write_all(b"enable\n")?;
    let mut reply = [0u8; 4];
    loop {
        match ack_r.read(&mut reply) {
            Ok(n) if n > 0 => return Ok(()),
            Ok(_) => alive("acknowledging enable")?,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => alive("acknowledging enable")?,
            Err(e) => bail!("read {}: {e}", ack.display()),
        }
    }
}

/// Stops perf with SIGINT and waits for it to write out the recording.
fn stop_perf(perf: Child) -> Result<()> {
    unsafe { libc::kill(perf.id() as i32, libc::SIGINT) };
    finish_perf(perf, None)
}

/// Waits for perf, stopping it with SIGINT after `duration` seconds if given.
fn finish_perf(mut perf: Child, duration: Option<f64>) -> Result<()> {
    if let Some(secs) = duration {
        wait_until(&mut perf, Instant::now() + Duration::from_secs_f64(secs))?;
        unsafe { libc::kill(perf.id() as i32, libc::SIGINT) };
    }
    let status = perf.wait()?;
    // We stop perf with SIGINT; it may report that as its exit status
    // (128 + SIGINT) or as the signal.
    if !status.success()
        && status.code() != Some(128 + libc::SIGINT)
        && status.signal() != Some(libc::SIGINT)
    {
        bail!("perf record failed: {status}");
    }
    Ok(())
}

/// Ignores SIGINT in this process while alive, so Ctrl-C stops perf and the
/// workload while we stay around to finish the recording.
struct IgnoreSigint(libc::sighandler_t);

impl IgnoreSigint {
    fn new() -> Self {
        IgnoreSigint(unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) })
    }
}

impl Drop for IgnoreSigint {
    fn drop(&mut self) {
        unsafe { libc::signal(libc::SIGINT, self.0) };
    }
}

fn find_tracebox(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let from_path = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        .map(|d| d.join("tracebox"));
    from_path
        .chain(std::iter::once(PathBuf::from("/usr/local/bin/tracebox")))
        .find(|p| p.exists())
}

/// Perfetto config, streamed to disk every second so long recordings keep
/// their scheduling data: scheduling, wakeups, syscalls (optional), irqs, cpu
/// frequency/idle, memory counters (rss_stat, per-process and system memory,
/// PSI, thermal).
fn perfetto_config(syscalls: bool) -> String {
    let events = [
        "sched/sched_switch",
        "sched/sched_waking",
        "sched/sched_wakeup_new",
        "sched/sched_process_exit",
        "sched/sched_process_free",
        "sched/sched_blocked_reason",
        "task/task_newtask",
        "task/task_rename",
        "raw_syscalls/sys_enter",
        "raw_syscalls/sys_exit",
        "irq/irq_handler_entry",
        "irq/irq_handler_exit",
        "irq/softirq_entry",
        "irq/softirq_exit",
        "power/cpu_frequency",
        "power/cpu_idle",
        "power/suspend_resume",
        "kmem/rss_stat",
    ];
    let events = events
        .iter()
        .filter(|e| syscalls || !e.starts_with("raw_syscalls/"))
        .fold(String::new(), |mut s, e| {
            let _ = writeln!(s, "      ftrace_events: \"{e}\"");
            s
        });
    format!(
        r#"write_into_file: true
file_write_period_ms: 1000
buffers {{ size_kb: 131072 fill_policy: DISCARD }}
buffers {{ size_kb: 16384 fill_policy: DISCARD }}
data_sources {{
  config {{
    name: "linux.ftrace"
    target_buffer: 0
    ftrace_config {{
{events}      compact_sched {{ enabled: true }}
      symbolize_ksyms: true
      buffer_size_kb: 16384
      drain_period_ms: 250
    }}
  }}
}}
data_sources {{
  config {{
    name: "linux.process_stats"
    target_buffer: 1
    process_stats_config {{ scan_all_processes_on_start: true proc_stats_poll_ms: 100 }}
  }}
}}
data_sources {{
  config {{
    name: "linux.sys_stats"
    target_buffer: 1
    sys_stats_config {{
      meminfo_period_ms: 100
      vmstat_period_ms: 100
      stat_period_ms: 100
      stat_counters: STAT_CPU_TIMES
      cpufreq_period_ms: 100
      psi_period_ms: 100
      thermal_period_ms: 100
    }}
  }}
}}
"#
    )
}

fn start_tracebox(tracebox: &Path, dir: &Path, syscalls: bool) -> Result<Child> {
    let cfg = dir.join("perfetto.cfg");
    write_file(&cfg, perfetto_config(syscalls))?;
    let log_path = dir.join("tracebox.log");
    let log = fs::File::create(&log_path).context(|| format!("create {}", log_path.display()))?;
    let child = Command::new(tracebox)
        .arg("--txt")
        .arg("-c")
        .arg(&cfg)
        .arg("-o")
        .arg(dir.join("system.pftrace"))
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0) // keep terminal Ctrl-C away: it must outlive perf
        .spawn()
        .context(|| format!("run {}", tracebox.display()))?;
    // Ready once ftrace has sched_switch enabled.
    let tracefs = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .map(Path::new)
        .find(|p| p.join("events").exists())
        .map(|p| p.join("events/sched/sched_switch/enable"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if tracefs
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .is_some_and(|s| s.trim() == "1")
        {
            return Ok(child);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    stop(child, "tracebox");
    bail!(
        "tracebox did not start ftrace within 10s; see {}",
        dir.join("tracebox.log").display()
    );
}

fn stop(mut child: Child, what: &str) {
    unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
    if let Err(e) = child.wait() {
        eprintln!("warning: waiting for {what}: {e}");
    }
}

/// (tsc, CLOCK_BOOTTIME ns) pairs; keeps the tightest-bracketed samples.
pub fn sample_clock() -> Vec<(u64, u64)> {
    let mut samples: Vec<(u64, u64, u64)> = (0..200)
        .map(|_| {
            let t0 = unsafe { core::arch::x86_64::_rdtsc() };
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
            let t1 = unsafe { core::arch::x86_64::_rdtsc() };
            let ns = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
            // Wraps (and so sorts last) if the thread migrated in between.
            let width = t1.wrapping_sub(t0);
            (width, t0.wrapping_add(width / 2), ns)
        })
        .collect();
    samples.sort_unstable();
    samples
        .iter()
        .take(10)
        .map(|&(_, tsc, ns)| (tsc, ns))
        .collect()
}

/// Copies this process's vdso image; it is the same for every process.
fn dump_vdso(out: &Path) -> Result<()> {
    let maps = fs::read_to_string("/proc/self/maps").context(|| "read /proc/self/maps".into())?;
    let Some(line) = maps.lines().find(|l| l.ends_with("[vdso]")) else {
        return Ok(());
    };
    let range = line.split_whitespace().next().unwrap_or("");
    let (lo, hi) = range.split_once('-').unwrap_or(("0", "0"));
    let (lo, hi) = (
        u64::from_str_radix(lo, 16).unwrap_or(0),
        u64::from_str_radix(hi, 16).unwrap_or(0),
    );
    let bytes = unsafe { std::slice::from_raw_parts(lo as *const u8, (hi - lo) as usize) };
    write_file(out, bytes)?;
    Ok(())
}

/// Copies the executable files that running target tasks map but that decode
/// cannot find at their path: deleted ones (typically replaced by an update),
/// and those of tasks in another mount namespace (containers), whose path
/// names another file here or none. Their code would be decode errors, each
/// losing the trace up to the next sync point, which on a busy cpu includes
/// other tasks. The kernel still has them, through /proc/PID/map_files.
/// Saved as `INODE-PATH` (with `/` as `%`). Best effort: tasks may exit
/// meanwhile.
fn save_unreachable(out: &Path, target: &Target, system_wide: bool) {
    let pids: Vec<String> = match target {
        _ if system_wide => fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            .collect(),
        Target::Pids(list) | Target::Tids(list) => list.split(',').map(str::to_string).collect(),
        // A new process maps the current files.
        Target::Command(_) | Target::All => return,
    };
    let (mut saved, mut bytes, mut failed) = (0, 0, 0);
    let mut seen = std::collections::HashSet::new();
    for pid in pids {
        let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
            continue;
        };
        for line in maps.lines() {
            let Some(m) = FileMapping::parse(line) else {
                continue;
            };
            let name = saved_name(m.inode, m.path);
            if !seen.insert(name.clone()) || m.reachable() {
                continue;
            }
            let dest = out.join(name);
            let src = format!("/proc/{pid}/map_files/{:x}-{:x}", m.start, m.end);
            match copy_elf(&src, out, &dest) {
                Ok(Some(n)) => (saved, bytes) = (saved + 1, bytes + n),
                Ok(None) => {}
                Err(_) => {
                    let _ = fs::remove_file(&dest);
                    failed += 1;
                }
            }
        }
    }
    if saved > 0 {
        eprintln!(
            "saved {saved} binaries that tasks run but that are not at their path (deleted, or in a container) ({} MiB)",
            bytes >> 20
        );
    }
    if failed > 0 {
        eprintln!(
            "warning: could not save {failed} binaries that tasks run but that are not at their path (reading them needs root); their code will not decode"
        );
    }
}

/// Copies `src` to `dest` (in `dir`) if it is an ELF file: not e.g. JIT code
/// in a memfd, which changes as it runs. Returns the bytes copied.
fn copy_elf(src: &str, dir: &Path, dest: &Path) -> std::io::Result<Option<u64>> {
    use std::io::Seek;
    let mut from = fs::File::open(src)?;
    let mut magic = [0u8; 4];
    if from.read_exact(&mut magic).is_err() || &magic != b"\x7fELF" {
        return Ok(None);
    }
    from.rewind()?;
    fs::create_dir_all(dir)?;
    std::io::copy(&mut from, &mut fs::File::create(dest)?).map(Some)
}

/// An executable file mapping, from a /proc/PID/maps line.
struct FileMapping<'a> {
    start: u64,
    end: u64,
    inode: u64,
    /// Without the " (deleted)" suffix.
    path: &'a str,
    deleted: bool,
}

impl<'a> FileMapping<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let mut f = line.splitn(6, ' ');
        let (range, perms, _offset, _dev, inode) =
            (f.next()?, f.next()?, f.next()?, f.next()?, f.next()?);
        let path = f.next()?.trim_start();
        let (path, deleted) = match path.strip_suffix(" (deleted)") {
            Some(p) => (p, true),
            None => (path, false),
        };
        let (start, end) = range.split_once('-')?;
        (perms.contains('x') && path.starts_with('/')).then_some(FileMapping {
            start: u64::from_str_radix(start, 16).ok()?,
            end: u64::from_str_radix(end, 16).ok()?,
            inode: inode.parse().ok()?,
            path,
            deleted,
        })
    }

    /// Whether the file at the path (in our mount namespace) is the mapped
    /// one. By inode only: the device numbers in maps and from stat differ
    /// on some filesystems (btrfs subvolumes).
    fn reachable(&self) -> bool {
        use std::os::unix::fs::MetadataExt;
        !self.deleted && fs::metadata(self.path).is_ok_and(|m| m.ino() == self.inode)
    }
}

/// File name for the saved copy of `path` (inode `inode`).
pub fn saved_name(inode: u64, path: &str) -> String {
    format!("{inode}{}", saved_suffix(path))
}

/// The part of `saved_name` that names the path.
pub fn saved_suffix(path: &str) -> String {
    format!("-{}", path.replace('/', "%"))
}

/// `__run-after FD -- CMD...`: waits for a byte on FD, then execs CMD; exits
/// if FD closes without one. Used so tracing is active before the workload
/// starts, and the workload never runs untraced.
pub fn run_after(args: &[String]) -> Result<()> {
    let (Some(fd), Some(cmd)) = (
        args.first().and_then(|f| f.parse::<i32>().ok()),
        args.get(2..),
    ) else {
        bail!("usage: __run-after FD -- COMMAND");
    };
    if cmd.is_empty() {
        bail!("usage: __run-after FD -- COMMAND");
    }
    let mut b = 0u8;
    let n = unsafe { libc::read(fd, &mut b as *mut u8 as *mut _, 1) };
    unsafe { libc::close(fd) };
    if n != 1 {
        bail!("not starting {}: recording failed to start", cmd[0]);
    }
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    bail!("exec {}: {err}", cmd[0]);
}

fn write_file(path: &Path, contents: impl AsRef<[u8]>) -> Result<()> {
    fs::write(path, contents).context(|| format!("write {}", path.display()))
}

/// A close-on-exec pipe: (read end, write end).
fn pipe() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// The user behind sudo, or ourselves.
fn invoking_user() -> (u32, u32) {
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse().ok());
    match (env("SUDO_UID"), env("SUDO_GID")) {
        (Some(u), Some(g)) => (u, g),
        _ => unsafe { (libc::getuid(), libc::getgid()) },
    }
}

/// Hands the record directory, recursively, to the user behind sudo.
fn give_to_invoking_user(dir: &Path) {
    let (uid, gid) = invoking_user();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(p) = todo.pop() {
        if let Ok(entries) = fs::read_dir(&p) {
            todo.extend(entries.flatten().map(|e| e.path()));
        }
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) {
            unsafe { libc::lchown(c.as_ptr(), uid, gid) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_mappings_are_found() {
        let m = FileMapping::parse(
            "0021e000-0021f000 r-xp 00001000 103:02 4433 /usr/lib/libXi.so.6 (deleted)",
        )
        .unwrap();
        // maps pads addresses with zeros; map_files names do not.
        assert_eq!(
            (m.start, m.end, m.inode, m.path, m.deleted),
            (0x21e000, 0x21f000, 4433, "/usr/lib/libXi.so.6", true)
        );
        // A path with spaces.
        let m = FileMapping::parse("1-2 r-xp 0 0:1 9 /opt/my app/bin (deleted)").unwrap();
        assert_eq!(m.path, "/opt/my app/bin");
        let m = FileMapping::parse("1-2 r-xp 0 0:1 9 /usr/lib/libXi.so.6").unwrap();
        assert!(!m.deleted);
        // Not executable, not a file.
        assert!(FileMapping::parse("1-2 r--p 0 0:1 9 /usr/lib/libXi.so.6").is_none());
        assert!(FileMapping::parse("1-2 r-xp 0 0:0 0 [vdso]").is_none());
        assert_eq!(saved_name(9, "/usr/lib/a.so"), "9-%usr%lib%a.so");
    }

    #[test]
    fn only_files_not_at_their_path_are_saved() {
        use std::os::unix::fs::MetadataExt;
        let exe = std::env::current_exe().unwrap();
        let (path, ino) = (exe.to_str().unwrap(), fs::metadata(&exe).unwrap().ino());
        let line = |ino: u64, tail: &str| format!("1-2 r-xp 0 0:1 {ino} {path}{tail}");
        let reachable = |l: String| FileMapping::parse(&l).unwrap().reachable();
        assert!(reachable(line(ino, "")));
        // Another mount namespace's file at the same path, or none.
        assert!(!reachable(line(ino + 1, "")));
        assert!(!reachable(line(ino, "/missing")));
        assert!(!reachable(line(ino, " (deleted)")));
    }

    #[test]
    fn cyc_is_optional() {
        assert_eq!(
            pt_config(Scope::Both, false),
            "intel_pt/cyc=0,mtc=1,mtc_period=3,tsc=1/"
        );
        assert!(pt_config(Scope::User, true).starts_with("intel_pt/cyc=1,"));
        assert!(pt_config(Scope::User, true).ends_with("/u"));
    }

    #[test]
    fn syscalls_are_optional() {
        assert!(perfetto_config(true).contains("raw_syscalls/sys_enter"));
        let without = perfetto_config(false);
        assert!(!without.contains("raw_syscalls"));
        assert!(without.contains("sched/sched_switch"));
    }
}
