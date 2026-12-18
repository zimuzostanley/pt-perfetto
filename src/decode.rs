//! Intel PT -> per-thread runs of timed elements, one unit at a time.
//!
//! Tracing for a task stops when it is scheduled out (or enters the kernel,
//! when only user space is traced) and restarts (TIP.PGE) when a traced task
//! runs again, so a unit's output is cut into runs at each restart.
//!
//! The thread of a run comes from perf's AUX records (which thread's time
//! slice wrote those bytes) or, when tracing every task (`-a`), from perf's
//! context-switch records at the run's start time. With kernel tracing a run
//! can also go on across a switch (through `__switch_to`) into the next task.

use crate::addrspace::{AddrSpace, FuncKey, Generation, SpaceId, NO_SPACE};
use crate::ipt::{self, Block, Decoder, Event, ImageCache, ImageHandle, Params};
use crate::perf::{self, PerfData, TimeConv};
use crate::stack::{Code, Element, End, Item, Loss, LossMark};
use crate::timing::{self, Clock, Timer};
use crate::units::{self, Owners, Unit};
use crate::x86::{self, Branch};
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::rc::Rc;

/// The page-table base in CR3, without the PCID (low 12 bits) and the
/// kernel/user table selector of page-table isolation (bit 12).
const CR3_TABLES: u64 = 0x000f_ffff_ffff_e000;

/// The idle task is tid 0 on every cpu at once; each cpu's gets its own id.
pub fn task(tid: i32, cpu: i32) -> i32 {
    if tid == 0 {
        IDLE_BASE - cpu
    } else {
        tid
    }
}

/// Task ids at and below this are idle tasks: IDLE_BASE - cpu.
pub const IDLE_BASE: i32 = -2;

/// No task: the run is not output.
pub const NO_TASK: i32 = -1;

/// Which task runs on each cpu over time (perf clock), from switch records.
/// Used where AUX records do not say who wrote the data (system-wide
/// tracing, where tracing does not stop at context switches).
#[derive(Default)]
pub struct Switches {
    /// Per cpu, in time order: (perf time, task, written at switch-out).
    by_cpu: HashMap<i32, Vec<(u64, i32, bool)>>,
}

/// Who runs on a cpu at some time, by the switch records.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Running {
    pub tid: i32,
    /// Inside a context switch: perf writes the switch-out record before
    /// `__switch_to` and the switch-in record after it, so `tid` (the task
    /// switching out) may already have switched to this task. It has once
    /// execution reaches perf time `until` (the switch-in record).
    pub switching_to: Option<(i32, u64)>,
}

impl Switches {
    pub fn new(perf: &PerfData) -> Switches {
        let mut by_cpu: HashMap<i32, Vec<(u64, i32, bool)>> = HashMap::new();
        for r in &perf.records {
            let (tid, out) = match r.event {
                perf::Event::Switch { out: false, .. } | perf::Event::ItraceStart { .. } => {
                    (r.id.tid, false)
                }
                perf::Event::Switch {
                    out: true,
                    other_tid,
                    ..
                } if other_tid >= 0 => (other_tid, true),
                _ => continue,
            };
            by_cpu
                .entry(r.id.cpu as i32)
                .or_default()
                .push((r.id.time, tid, out));
        }
        for v in by_cpu.values_mut() {
            v.sort_by_key(|&(t, ..)| t);
        }
        Switches { by_cpu }
    }

    /// The task running on `cpu` at `time`.
    pub fn running(&self, cpu: i32, time: u64) -> Option<Running> {
        let v = self.by_cpu.get(&cpu)?;
        let i = v.partition_point(|&(t, ..)| t <= time).checked_sub(1)?;
        let (_, tid, out) = v[i];
        let switch_in = v[i + 1..].iter().find(|&&(_, _, out)| !out);
        Some(match (out, i.checked_sub(1), switch_in) {
            (true, Some(prev), Some(&(until, ..))) => Running {
                tid: task(v[prev].1, cpu),
                switching_to: Some((task(tid, cpu), until)),
            },
            _ => Running {
                tid: task(tid, cpu),
                switching_to: None,
            },
        })
    }

    /// The task the next switch on `cpu` after `time` switches to.
    pub fn next(&self, cpu: i32, time: u64) -> Option<i32> {
        let v = self.by_cpu.get(&cpu)?;
        v.get(v.partition_point(|&(t, ..)| t <= time))
            .map(|&(_, tid, _)| task(tid, cpu))
    }
}

pub fn params(perf: &PerfData) -> Params {
    let (family, model, stepping) = perf.cpu.unwrap_or((6, 0, 0));
    let pt = perf.pt.unwrap_or_default();
    Params {
        family,
        model,
        stepping,
        tsc_ctc_ratio_n: pt.tsc_ctc_ratio_n,
        tsc_ctc_ratio_d: pt.tsc_ctc_ratio_d,
        mtc_freq: perf.mtc_freq().unwrap_or(0),
        nom_freq: pt.max_nonturbo_ratio,
        cyc: perf.cyc(),
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub units: u64,
    pub bytes: u64,
    /// Gaps between AUX chunks (perf lost data).
    pub gaps: u64,
    pub truncated: u64,
    pub blocks: u64,
    pub insns: u64,
    pub elements: u64,
    pub runs: u64,
    /// Bytes skipped to (re)synchronize at a PSB.
    pub unsynced_bytes: u64,
    pub overflows: u64,
    /// Runs attributed by the switch sideband because no AUX record covers them.
    pub attributed_by_time: u64,
    /// Runs no thread could be found for (dropped).
    pub unattributed_runs: u64,
    /// Execs found inside a run (traced kernel code goes through them).
    pub execs_in_run: u64,
    /// Context switches found inside traced kernel code.
    pub switches: u64,
    /// Runs that started inside a context switch, after `__switch_to`.
    pub after_switch: u64,
    /// libipt error code -> count.
    pub errors: BTreeMap<i32, u64>,
    /// (binary, elf address, error code) -> count.
    pub error_sites: HashMap<(u32, u64, i32), u64>,
    /// Code blocks at addresses no mapping covers.
    pub unresolved_ips: u64,
    /// Times a non-idle task's core stopped (see `Loss::CpuStopped`), and
    /// their total length in ns.
    pub cpu_stops: u64,
    pub cpu_stopped_ns: u64,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.units += o.units;
        self.bytes += o.bytes;
        self.gaps += o.gaps;
        self.truncated += o.truncated;
        self.blocks += o.blocks;
        self.insns += o.insns;
        self.elements += o.elements;
        self.runs += o.runs;
        self.unsynced_bytes += o.unsynced_bytes;
        self.overflows += o.overflows;
        self.attributed_by_time += o.attributed_by_time;
        self.unattributed_runs += o.unattributed_runs;
        self.cpu_stops += o.cpu_stops;
        self.cpu_stopped_ns += o.cpu_stopped_ns;
        self.switches += o.switches;
        self.after_switch += o.after_switch;
        self.execs_in_run += o.execs_in_run;
        for (k, v) in &o.errors {
            *self.errors.entry(*k).or_default() += v;
        }
        for (k, v) in &o.error_sites {
            *self.error_sites.entry(*k).or_default() += v;
        }
        self.unresolved_ips += o.unresolved_ips;
    }
}

/// Timed elements of one run (or the part of it in one unit), in execution
/// order. A thread runs on one cpu at a time, so ordering its chunks by first
/// timestamp orders its execution.
pub struct Chunk {
    pub tid: i32,
    pub cpu: i32,
    pub elements: Vec<Element>,
}

/// What decoding one unit produced.
#[derive(Default)]
pub struct Output {
    pub chunks: Vec<Chunk>,
    /// Losses for the loss track that no thread's elements carry.
    pub marks: Vec<LossMark>,
    pub stats: Stats,
    pub timing: timing::Stats,
}

pub struct Context<'a> {
    pub perf: &'a PerfData,
    pub space: &'a AddrSpace,
    pub owners: &'a Owners,
    pub switches: &'a Switches,
    pub params: Params,
    pub time_conv: TimeConv,
    pub clock: Clock,
    /// System-wide kernel tracing: entering `__switch_to` (on the next task's
    /// stack) switches tasks without a trace restart.
    pub switch_ip: Option<u64>,
}

/// Decodes units. libipt's section cache (with its decoded-block cache) and
/// one image per process live as long as this, so a thread keeps one.
pub struct Worker<'a> {
    /// Declared before `cache`, so dropped before it.
    images: HashMap<SpaceId, Rc<ImageHandle>>,
    cache: ImageCache,
    cx: &'a Context<'a>,
}

impl<'a> Worker<'a> {
    pub fn new(cx: &'a Context<'a>) -> Self {
        Worker {
            images: HashMap::new(),
            cache: ImageCache::new(),
            cx,
        }
    }

    fn image(&mut self, id: SpaceId) -> Rc<ImageHandle> {
        let (space, cache) = (self.cx.space, &mut self.cache);
        let image = self.images.entry(id).or_insert_with(|| {
            let mut image = ImageHandle::new();
            for m in space.mappings(id).iter().chain(space.kernel_mappings()) {
                let bin = &space.binaries[m.bin as usize];
                let Some(data) = &bin.data else { continue };
                let size = (m.end - m.start).min((data.len() as u64).saturating_sub(m.pgoff));
                if let Some(isid) = cache.add_file(&bin.file, m.pgoff, size, m.start) {
                    cache.add_to(&mut image, isid);
                }
            }
            Rc::new(image)
        });
        Rc::clone(image)
    }

    pub fn decode(&mut self, unit: &Unit) -> Output {
        let data = unit.data(&self.cx.perf.map);
        let start = self.cx.clock.ns(self.cx.time_conv.ns_to_tsc(unit.time));
        let timer = Timer::new(self.cx.clock).starting_at(start);
        let mut out = Builder::new(self.cx.space, unit.cpu, timer);
        let mut stats = Stats {
            units: 1,
            bytes: data.len() as u64,
            ..Default::default()
        };
        match unit.loss_before {
            Some(Loss::Truncated) => stats.truncated += 1,
            Some(_) => stats.gaps += 1,
            None => {}
        }
        out.pending_loss = unit.loss_before;
        if let Some(mut dec) = Decoder::new(&data, &self.cx.params) {
            let stops = ipt::stopped(&data, &self.cx.params);
            self.run(unit, &data, &mut dec, &stops, &mut out, &mut stats);
            if let Some(loss) = unit.loss_after {
                out.lost(out.last_tsc, loss);
            }
            out.end_run(unit.stop.tsc.or(dec.time()));
        }
        stats.elements = out.elements;
        stats.runs = out.runs;
        stats.after_switch = out.relabeled;
        Output {
            chunks: out.chunks,
            marks: out.marks,
            stats,
            timing: out.timer.stats,
        }
    }

    /// The thread that wrote byte `pos` of the unit, at raw time `tsc`.
    fn attribute(&self, unit: &Unit, pos: u64, tsc: u64, stats: &mut Stats) -> Running {
        let known = |tid| Running {
            tid,
            switching_to: None,
        };
        if let Some(tid) = unit.fixed_tid {
            return known(tid);
        }
        if let Some((tid, _)) = self.cx.owners.get(units::key(unit), unit.aux_offset(pos)) {
            return known(tid);
        }
        match self
            .cx
            .switches
            .running(unit.cpu, self.cx.time_conv.tsc_to_ns(tsc))
        {
            Some(running) => {
                stats.attributed_by_time += 1;
                running
            }
            None => {
                stats.unattributed_runs += 1;
                known(NO_TASK)
            }
        }
    }

    /// A context switch inside traced kernel code: the code from here on runs
    /// on the next task's stack. Its run continues where it was switched out,
    /// so there is no restart.
    /// `tsc`: the decoder's time at the switch.
    fn switch_task(
        &mut self,
        unit: &Unit,
        tsc: u64,
        dec: &mut Decoder,
        out: &mut Builder,
        stats: &mut Stats,
    ) {
        let time = self.cx.time_conv.tsc_to_ns(tsc);
        let tid = self.cx.switches.next(unit.cpu, time).unwrap_or_else(|| {
            stats.unattributed_runs += 1;
            NO_TASK
        });
        stats.switches += 1;
        out.flush();
        out.end_run(Some(tsc));
        out.start_run(tid, time);
        out.push(Element {
            ts: tsc,
            item: Item::SwitchedIn,
        });
        dec.set_image(self.image(out.asid));
    }

    /// Starts a run for whoever wrote the data at the decoder's position.
    fn start_run(&mut self, unit: &Unit, dec: &mut Decoder, out: &mut Builder, stats: &mut Stats) {
        let tsc = dec.time().unwrap_or(out.last_tsc);
        let running = self.attribute(unit, dec.offset(), tsc, stats);
        out.start_run(running.tid, self.cx.time_conv.tsc_to_ns(tsc));
        out.switching_to = running
            .switching_to
            .map(|(tid, until)| (tid, self.cx.time_conv.ns_to_tsc(until)));
        dec.set_image(self.image(out.asid));
    }

    /// The libipt block/event loop over one unit.
    /// `data`: the unit's trace, which `dec` decodes. `stops`: the stops of
    /// the core in it (see `ipt::stopped`).
    fn run(
        &mut self,
        unit: &Unit,
        data: &[u8],
        dec: &mut Decoder,
        stops: &[ipt::Stop],
        out: &mut Builder,
        stats: &mut Stats,
    ) {
        let mut stops = stops.iter().peekable();
        let mut status = dec.sync_forward();
        stats.unsynced_bytes += if status.is_ok() {
            dec.sync_offset()
        } else {
            unit.len() as u64
        };
        if status.is_ok()
            && out.pending_loss.is_none()
            && ipt::carries_flow(&data[..dec.sync_offset() as usize])
        {
            out.pending_loss = Some(Loss::Unsynced);
        }
        if status.is_ok() {
            self.start_run(unit, dec, out, stats);
        }
        // Past its last packet (pts_eos) the decoder goes on through code that
        // needs no packets. The next unit decodes that code from its PSB's
        // ip, so this unit stops there.
        let mut tail = false;
        let mut block = Block::zeroed();
        let mut event = Event::zeroed();
        loop {
            match status {
                Ok(flags) if flags & ipt::PTS_EVENT_PENDING != 0 => {
                    status = dec.event(&mut event);
                    self.passed_stops(&mut stops, dec, out, stats);
                    if status.is_ok() {
                        self.event(unit, dec, &event, out, stats);
                    }
                }
                Ok(flags) if flags & ipt::PTS_EOS != 0 && !tail => {
                    tail = true;
                    status = Ok(flags & !ipt::PTS_EOS);
                }
                Ok(_) => {
                    block.ninsn = 0;
                    status = dec.next_block(&mut block);
                    self.passed_stops(&mut stops, dec, out, stats);
                    if let Some(stop) = unit.stop.ip.filter(|_| tail && block.ninsn > 0) {
                        if block.ip == stop {
                            break;
                        }
                        if (block.ip..=block.end_ip).contains(&stop) {
                            // Straight-line code up to the stop; its final branch is the next unit's.
                            block.iclass = ipt::iclass::OTHER;
                            out.block(&block, dec.time().unwrap_or(0), stats);
                            break;
                        }
                    }
                    // A block can carry valid instructions even when an error follows.
                    if block.ninsn > 0 {
                        let tsc = dec.time().unwrap_or(0);
                        if self.cx.switch_ip == Some(block.ip) {
                            self.switch_task(unit, tsc, dec, out, stats);
                        } else if let Some((next, _)) =
                            out.switching_to.filter(|&(_, until)| tsc >= until)
                        {
                            out.started_after_switch(next, self.cx.time_conv.tsc_to_ns(tsc));
                            dec.set_image(self.image(out.asid));
                        }
                        out.block(&block, tsc, stats);
                    }
                }
                Err(e) if -e == ipt::err::EOS => break,
                Err(e) => {
                    // Errors in runs that are dropped anyway do not matter.
                    if out.tid != NO_TASK {
                        *stats.errors.entry(-e).or_default() += 1;
                        let ip = if block.ninsn > 0 {
                            block.end_ip
                        } else {
                            block.ip
                        };
                        if let Some(hit) = out.space.resolve(out.asid, ip) {
                            *stats
                                .error_sites
                                .entry((hit.map.bin, hit.elf_addr, -e))
                                .or_default() += 1;
                        }
                        out.lost(out.last_tsc, Loss::Decode(-e));
                        out.pending_loss = Some(Loss::Decode(-e));
                    }
                    let before = dec.offset();
                    status = dec.sync_forward();
                    stats.unsynced_bytes += dec.sync_offset().saturating_sub(before);
                    if status.is_ok() {
                        self.start_run(unit, dec, out, stats);
                    }
                }
            }
        }
    }

    /// Marks the stops of the core the decoder has read past (see
    /// `ipt::stopped`). libipt reads packets ahead, so its clock takes the
    /// time after a stop a little later: the stop is marked at the first jump
    /// of the clock by at least the minimum, from the last reading before it,
    /// unless the decoder got past the stop's `until` first. In the idle task
    /// the core stops in C-states, which is not worth marking.
    fn passed_stops(
        &self,
        stops: &mut std::iter::Peekable<std::slice::Iter<ipt::Stop>>,
        dec: &mut Decoder,
        out: &mut Builder,
        stats: &mut Stats,
    ) {
        let pos = dec.offset();
        while let Some(&stop) = stops.next_if(|s| s.offset < pos) {
            out.stop_pending = Some(stop);
        }
        let Some(stop) = out.stop_pending else {
            return;
        };
        if pos > stop.until {
            out.stop_pending = None;
            return;
        }
        let Some(now) = dec.time() else { return };
        if out.last_tsc == 0 || now < out.last_tsc + ipt::min_stopped_tsc(&self.cx.params) {
            return;
        }
        out.stop_pending = None;
        if out.tid == NO_TASK || out.tid <= IDLE_BASE {
            return;
        }
        let (begin, end) = (self.cx.clock.ns(out.last_tsc), self.cx.clock.ns(now));
        stats.cpu_stops += 1;
        stats.cpu_stopped_ns += end.saturating_sub(begin);
        out.marks.push(LossMark {
            begin,
            end,
            tid: Some(out.tid),
            cpu: Some(out.cpu),
            loss: if stop.frequency_change {
                Loss::FrequencyChange
            } else {
                Loss::CpuStopped
            },
        });
    }

    fn event(
        &mut self,
        unit: &Unit,
        dec: &mut Decoder,
        ev: &Event,
        out: &mut Builder,
        stats: &mut Stats,
    ) {
        // An event's time is libipt's clock when it was queued, which is never
        // later than its clock now unless that clock was since corrected
        // backwards: its estimate ran ahead (e.g. across a deep C-state, more
        // so with CYC) and the next timing packet (after an overflow, a TSC)
        // set it back. The corrected time is the right one; the overestimate
        // would hold every later element of the unit at it.
        let ts = match (ev.has_tsc(), dec.time()) {
            (false, _) => 0,
            (true, Some(now)) => ev.tsc.min(now),
            (true, None) => ev.tsc,
        };
        if ts != 0 {
            out.last_tsc = ts;
        }
        match ev.kind {
            ipt::ev::ENABLED => {
                // Every restart starts a new run, even for the same thread: it
                // may have run on another cpu meanwhile, and runs are what get
                // ordered across cpus.
                self.start_run(unit, dec, out, stats);
                out.push(Element {
                    ts,
                    item: Item::Resume,
                });
            }
            ipt::ev::DISABLED | ipt::ev::ASYNC_DISABLED | ipt::ev::STOP => {
                out.flush();
                let at = ev.async_disabled_at();
                if ev.kind == ipt::ev::ASYNC_DISABLED && at != 0 && !crate::addrspace::is_kernel(at)
                {
                    // An interrupt or exception taken in user code, into the
                    // untraced kernel (user-only tracing).
                    out.interrupted(at, stats);
                }
                out.push(Element {
                    ts,
                    item: Item::Pause,
                });
            }
            ipt::ev::ASYNC_BRANCH => {
                let (from, _to) = ev.async_branch();
                out.flush();
                out.interrupted(from, stats);
            }
            ipt::ev::PAGING | ipt::ev::ASYNC_PAGING => {
                let now = self.cx.time_conv.tsc_to_ns(out.last_tsc);
                let Some(exec) = &mut out.next_exec else {
                    return;
                };
                // The exec switched page tables, or has happened: tables also
                // switch on the way back to user code under page-table
                // isolation, and only after an exec's record is written.
                let tables = ev.cr3() & CR3_TABLES;
                let switched = *exec.tables.get_or_insert(tables) != tables;
                if switched || now >= exec.at {
                    let (space, at) = (exec.space, exec.at);
                    out.flush();
                    out.asid = space;
                    out.next_exec = out
                        .space
                        .next_exec(out.space.pid_of(out.tid), at)
                        .map(NextExec::new);
                    stats.execs_in_run += 1;
                    dec.set_image(self.image(out.asid));
                }
            }
            ipt::ev::OVERFLOW => {
                stats.overflows += 1;
                out.lost(ts, Loss::Overflow);
            }
            _ => {}
        }
    }
}

/// A function (or, without symbols, a mapping) at its runtime address range.
struct Resolved {
    space: SpaceId,
    range: Range<u64>,
    func: Option<FuncKey>,
    /// Key of `range.start`.
    base: FuncKey,
    /// `range.start` is where `func` is entered: a function's start, or a
    /// split-off part's that is called or jumped to (`foo.part.0`, not
    /// `foo.cold`, which holds code reached from inside `foo`).
    entered_at_start: bool,
}

/// Accumulates blocks into elements and runs into timed chunks.
struct Builder<'a> {
    space: &'a AddrSpace,
    cpu: i32,
    tid: i32,
    /// The address space the run's code is in.
    asid: SpaceId,
    /// Observed, not yet timed elements of the current run.
    run: Vec<Element>,
    /// Data was lost before the next run starts; tell that run's thread.
    pending_loss: Option<Loss>,
    timer: Timer,
    chunks: Vec<Chunk>,
    marks: Vec<LossMark>,
    /// The decoder read past the end of a stop of the core and its clock has
    /// not yet jumped (see `Worker::passed_stops`).
    stop_pending: Option<ipt::Stop>,
    /// The element being extended, and the runtime range of its function.
    cur: Option<(Element, Range<u64>)>,
    last_func: Option<Resolved>,
    last_tsc: u64,
    elements: u64,
    runs: u64,
    /// The next exec of the run's process, if any. With kernel tracing a run
    /// can go on through the exec into the new address space.
    next_exec: Option<NextExec>,
    /// The run started inside a context switch (see `Running`): (next task,
    /// raw time by which it runs). A run that gets there without passing
    /// `__switch_to` started after it, so it is the next task's.
    switching_to: Option<(i32, u64)>,
    relabeled: u64,
}

struct NextExec {
    /// Perf time of the exec record (written during the exec).
    at: u64,
    space: SpaceId,
    /// Page tables first seen; a switch to others is the exec.
    tables: Option<u64>,
}

impl NextExec {
    fn new(g: Generation) -> NextExec {
        NextExec {
            at: g.since,
            space: g.space,
            tables: None,
        }
    }
}

impl<'a> Builder<'a> {
    fn new(space: &'a AddrSpace, cpu: i32, timer: Timer) -> Self {
        Builder {
            space,
            cpu,
            tid: NO_TASK,
            asid: NO_SPACE,
            run: vec![],
            pending_loss: None,
            timer,
            chunks: vec![],
            marks: vec![],
            stop_pending: None,
            cur: None,
            last_func: None,
            last_tsc: 0,
            elements: 0,
            runs: 0,
            next_exec: None,
            switching_to: None,
            relabeled: 0,
        }
    }

    /// Ends the current run and starts one for `tid` (NO_TASK: unknown,
    /// dropped) at perf time `time`.
    fn start_run(&mut self, tid: i32, time: u64) {
        self.end_run(None);
        // Time passes legitimately before a restart.
        self.stop_pending = None;
        self.set_task(tid, time);
        self.runs += (tid != NO_TASK) as u64;
        if let Some(loss) = self.pending_loss.take() {
            self.push(Element {
                ts: self.last_tsc,
                item: Item::Lost(loss),
            });
        }
    }

    /// The run's task, at perf time `time`.
    fn set_task(&mut self, tid: i32, time: u64) {
        self.tid = tid;
        self.switching_to = None;
        let pid = self.space.pid_of(tid);
        self.asid = self.space.space_of(pid, time);
        self.next_exec = self.space.next_exec(pid, time).map(NextExec::new);
    }

    /// The run started after `__switch_to` (see `switching_to`): it is
    /// `next`'s, at perf time `time`. The code before this unit went through
    /// that `__switch_to` and switched `next` in, so its run just goes on.
    fn started_after_switch(&mut self, next: i32, time: u64) {
        self.set_task(next, time);
        self.relabeled += 1;
    }

    /// Times the current run and hands it out. `next_raw` is the raw time
    /// where it ends, if known.
    fn end_run(&mut self, next_raw: Option<u64>) {
        self.flush();
        if self.run.is_empty() {
            return;
        }
        let mut elements = std::mem::take(&mut self.run);
        let timed = self.timer.finish(&mut elements, next_raw);
        let lost = match (self.tid, timed) {
            (NO_TASK, _) => Some(Loss::Unattributed),
            (_, false) => Some(Loss::Untimed),
            _ => None,
        };
        if let Some(loss) = lost {
            self.marks.push(LossMark {
                begin: elements[0].ts,
                end: elements[elements.len() - 1].ts,
                tid: (self.tid != NO_TASK).then_some(self.tid),
                cpu: Some(self.cpu),
                loss,
            });
        }
        if self.tid != NO_TASK {
            self.chunks.push(Chunk {
                tid: self.tid,
                cpu: self.cpu,
                elements,
            });
        }
    }

    fn push(&mut self, mut e: Element) {
        self.timer.observe(&mut e);
        self.run.push(e);
        self.elements += 1;
    }

    fn flush(&mut self) {
        if let Some((e, _)) = self.cur.take() {
            self.push(e);
        }
    }

    fn lost(&mut self, ts: u64, loss: Loss) {
        self.flush();
        self.push(Element {
            ts,
            item: Item::Lost(loss),
        });
    }

    /// An interrupt or exception was taken at `at`: the last element ends
    /// there. libipt ends a block with a call or return only once it has
    /// executed, so after one the interrupt came at its destination (e.g. a
    /// page fault on the first instruction of the called function). That
    /// function was entered, or returned into, and is what was interrupted.
    fn interrupted(&mut self, at: u64, stats: &mut Stats) {
        let Some(Element {
            ts,
            item: Item::Code(c),
        }) = self.run.last_mut()
        else {
            return;
        };
        if !matches!(c.end, End::Call { .. } | End::Ret) {
            c.end = End::Interrupt { ret: at };
            return;
        }
        let ts = if self.last_tsc != 0 {
            self.last_tsc
        } else {
            *ts
        };
        let (func, entry, _) = self.resolve(at, stats);
        self.push(Element {
            ts,
            item: Item::Code(Code {
                func,
                entry,
                ip: at,
                ninsn: 0,
                end: End::Interrupt { ret: at },
                kernel: crate::addrspace::is_kernel(at),
            }),
        });
    }

    fn block(&mut self, b: &Block, tsc: u64, stats: &mut Stats) {
        stats.blocks += 1;
        stats.insns += b.ninsn as u64;
        let end = self.block_end(b);
        if let Some((
            Element {
                item: Item::Code(c),
                ..
            },
            range,
        )) = &mut self.cur
        {
            if c.end == End::Next && range.contains(&b.ip) {
                c.ninsn += b.ninsn as u32;
                c.end = end;
                self.last_tsc = tsc;
                return;
            }
        }
        self.flush();
        let (func, entry, range) = self.resolve(b.ip, stats);
        let code = Code {
            func,
            entry,
            ip: b.ip,
            ninsn: b.ninsn as u32,
            end,
            kernel: crate::addrspace::is_kernel(b.ip),
        };
        // The block started executing around the previous reading.
        let ts = if self.last_tsc != 0 {
            self.last_tsc
        } else {
            tsc
        };
        self.cur = Some((
            Element {
                ts,
                item: Item::Code(code),
            },
            range,
        ));
        self.last_tsc = tsc;
    }

    /// (function, entry key, runtime range of the function) for `ip`. Blocks
    /// mostly stay in one function, so the last answer is reused.
    fn resolve(&mut self, ip: u64, stats: &mut Stats) -> (Option<FuncKey>, FuncKey, Range<u64>) {
        let at = |f: &Resolved| {
            let entry = match f.func {
                Some(func) if f.entered_at_start && ip == f.range.start => func,
                _ => FuncKey {
                    bin: f.base.bin,
                    addr: f.base.addr + (ip - f.range.start),
                },
            };
            (f.func, entry, f.range.clone())
        };
        if let Some(f) = self
            .last_func
            .as_ref()
            .filter(|f| f.space == self.asid && f.range.contains(&ip))
        {
            return at(f);
        }
        let Some(hit) = self.space.resolve(self.asid, ip) else {
            stats.unresolved_ips += 1;
            return (
                None,
                FuncKey {
                    bin: u32::MAX,
                    addr: ip,
                },
                ip..ip + 1,
            );
        };
        let bin = hit.map.bin;
        let f = match hit.bin.symbols.lookup(hit.elf_addr) {
            Some(s) => {
                let lo = ip - (hit.elf_addr - s.start);
                Resolved {
                    space: self.asid,
                    range: lo..lo + (s.end - s.start),
                    func: Some(FuncKey { bin, addr: s.owner }),
                    base: FuncKey { bin, addr: s.start },
                    entered_at_start: !s.cold,
                }
            }
            None => Resolved {
                space: self.asid,
                // Code without a symbol, up to the nearest functions with one
                // (e.g. a PLT stub must not run on into the function it jumps to).
                range: {
                    let gap = hit.bin.symbols.gap(hit.elf_addr);
                    let lo = ip.saturating_sub(hit.elf_addr - gap.start);
                    let hi = ip.saturating_add(gap.end - hit.elf_addr);
                    lo.max(hit.map.start)..hi.min(hit.map.end)
                },
                func: None,
                base: FuncKey {
                    bin,
                    addr: hit.elf_addr - (ip - hit.map.start),
                },
                entered_at_start: false,
            },
        };
        let r = at(&f);
        self.last_func = Some(f);
        r
    }

    /// How the last instruction of a block transfers control.
    fn block_end(&self, b: &Block) -> End {
        let decoded = || -> Option<(Branch, usize)> {
            if b.truncated() {
                x86::classify(&b.raw[..b.size as usize])
            } else {
                x86::classify(self.space.code(self.asid, b.end_ip, 15)?)
            }
        };
        match b.iclass {
            ipt::iclass::CALL => match decoded() {
                Some((Branch::Call, len)) => End::Call {
                    ret: b.end_ip + len as u64,
                },
                _ => End::Call { ret: 0 },
            },
            ipt::iclass::RETURN => End::Ret,
            ipt::iclass::FAR_CALL => End::Syscall {
                ret: decoded().map_or(0, |(_, len)| b.end_ip + len as u64),
            },
            ipt::iclass::FAR_RETURN => End::Iret,
            // libipt may leave the class out (e.g. for cached blocks).
            ipt::iclass::ERROR => match decoded() {
                Some((Branch::Call, len)) => End::Call {
                    ret: b.end_ip + len as u64,
                },
                Some((Branch::Ret, _)) => End::Ret,
                Some((Branch::FarCall, len)) => End::Syscall {
                    ret: b.end_ip + len as u64,
                },
                Some((Branch::FarRet, _)) => End::Iret,
                _ => End::Next,
            },
            _ => End::Next,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IN: bool = false;
    const OUT: bool = true;

    /// Switch records on `cpu` as (perf time, task, out). As in perf's
    /// cpu-wide records, a switch-out record names the task coming in.
    fn on_cpu(cpu: i32, records: &[(u64, i32, bool)]) -> Switches {
        Switches {
            by_cpu: HashMap::from([(cpu, records.to_vec())]),
        }
    }

    fn just(tid: i32) -> Option<Running> {
        Some(Running {
            tid,
            switching_to: None,
        })
    }

    #[test]
    fn nothing_is_known_before_the_first_record_or_on_another_cpu() {
        let s = on_cpu(0, &[(100, 7, IN)]);
        assert_eq!(s.running(0, 99), None);
        assert_eq!(s.running(1, 100), None);
    }

    #[test]
    fn a_switch_in_record_starts_its_task() {
        let s = on_cpu(0, &[(100, 7, IN), (200, 8, IN)]);
        assert_eq!(s.running(0, 100), just(7));
        assert_eq!(s.running(0, 199), just(7));
        assert_eq!(s.running(0, 200), just(8));
    }

    #[test]
    fn between_switch_out_and_switch_in_the_old_task_is_switching() {
        let s = on_cpu(0, &[(100, 7, IN), (200, 8, OUT), (210, 8, IN)]);
        assert_eq!(s.running(0, 199), just(7));
        let switching = Some(Running {
            tid: 7,
            switching_to: Some((8, 210)),
        });
        assert_eq!(s.running(0, 200), switching);
        assert_eq!(s.running(0, 209), switching);
        assert_eq!(s.running(0, 210), just(8));
    }

    #[test]
    fn the_idle_task_gets_an_id_per_cpu() {
        let s = on_cpu(3, &[(100, 7, IN), (200, 0, OUT), (210, 0, IN)]);
        let idle = IDLE_BASE - 3;
        assert_eq!(
            s.running(3, 205),
            Some(Running {
                tid: 7,
                switching_to: Some((idle, 210)),
            })
        );
        assert_eq!(s.running(3, 210), just(idle));
    }

    #[test]
    fn next_names_the_task_of_the_first_later_record() {
        let s = on_cpu(0, &[(100, 7, IN), (200, 8, OUT), (210, 8, IN)]);
        assert_eq!(s.next(0, 50), Some(7));
        assert_eq!(s.next(0, 100), Some(8));
        assert_eq!(s.next(0, 210), None);
        assert_eq!(s.next(1, 0), None);
    }
}
