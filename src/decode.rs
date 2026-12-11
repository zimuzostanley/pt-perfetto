//! Intel PT -> per-thread runs of timed elements, one unit at a time.
//!
//! Tracing for a task stops when it is scheduled out (or enters the kernel,
//! when only user space is traced) and restarts (TIP.PGE) when a traced task
//! runs again, so a unit's output is cut into runs at each restart. The
//! thread of a run is the one perf's AUX records say wrote those bytes.

use crate::addrspace::{AddrSpace, FuncKey};
use crate::ipt::{self, Block, Decoder, Event, ImageCache, ImageHandle, Params};
use crate::perf::{self, PerfData, TimeConv};
use crate::stack::{Code, Element, End, Item, Loss};
use crate::timing::{self, Clock, Timer};
use crate::units::{self, Owners, Unit};
use crate::x86::{self, Branch};
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

/// Which thread runs on each cpu over time (perf clock), from switch records.
/// Used only where AUX records do not say who wrote the data.
#[derive(Default)]
pub struct Switches {
    by_cpu: HashMap<i32, Vec<(u64, i32)>>,
}

impl Switches {
    pub fn new(perf: &PerfData) -> Switches {
        let mut by_cpu: HashMap<i32, Vec<(u64, i32)>> = HashMap::new();
        for r in &perf.records {
            let tid = match r.event {
                perf::Event::Switch { out: false, .. } | perf::Event::ItraceStart { .. } => {
                    r.id.tid
                }
                perf::Event::Switch {
                    out: true,
                    other_tid,
                    ..
                } if other_tid >= 0 => other_tid,
                _ => continue,
            };
            by_cpu
                .entry(r.id.cpu as i32)
                .or_default()
                .push((r.id.time, tid));
        }
        for v in by_cpu.values_mut() {
            v.sort_by_key(|&(t, _)| t);
        }
        Switches { by_cpu }
    }

    pub fn running(&self, cpu: i32, time: u64) -> Option<i32> {
        let v = self.by_cpu.get(&cpu)?;
        let i = v.partition_point(|&(t, _)| t <= time).checked_sub(1)?;
        Some(v[i].1)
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
    /// Runs before their process's exec, in an image that is gone (dropped).
    pub pre_exec_runs: u64,
    /// libipt error code -> count.
    pub errors: BTreeMap<i32, u64>,
    /// (binary, elf address, error code) -> count.
    pub error_sites: HashMap<(u32, u64, i32), u64>,
    pub unresolved_ips: u64,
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
        self.pre_exec_runs += o.pre_exec_runs;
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
}

/// Decodes units. libipt's section cache (with its decoded-block cache) and
/// one image per process live as long as this, so a thread keeps one.
pub struct Worker<'a> {
    images: HashMap<i32, ImageHandle>,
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

    fn image(&mut self, pid: i32) -> &mut ImageHandle {
        let (space, cache) = (self.cx.space, &mut self.cache);
        self.images.entry(pid).or_insert_with(|| {
            let mut image = cache.new_image();
            for m in space.mappings(pid) {
                let bin = &space.binaries[m.bin as usize];
                let Some(data) = &bin.data else { continue };
                let size = (m.end - m.start).min((data.len() as u64).saturating_sub(m.pgoff));
                if let Some(isid) = cache.add_file(&bin.file, m.pgoff, size, m.start) {
                    cache.add_to(&mut image, isid);
                }
            }
            image
        })
    }

    pub fn decode(&mut self, unit: &Unit) -> Output {
        let data = unit.data(&self.cx.perf.map);
        let mut out = Builder::new(self.cx.space, unit.cpu, Timer::new(self.cx.clock));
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
            self.run(unit, &mut dec, &mut out, &mut stats);
            if let Some(loss) = unit.loss_after {
                out.lost(out.last_tsc, loss);
            }
            out.end_run(dec.time().map(|t| t.0));
        }
        stats.elements = out.elements;
        stats.runs = out.runs;
        Output {
            chunks: out.chunks,
            stats,
            timing: out.timer.stats,
        }
    }

    /// The thread that wrote byte `pos` of the unit, at raw time `tsc`.
    fn attribute(&self, unit: &Unit, pos: u64, tsc: u64, stats: &mut Stats) -> i32 {
        if let Some(tid) = unit.fixed_tid {
            return tid;
        }
        if let Some((tid, _)) = self.cx.owners.get(units::key(unit), unit.aux_offset(pos)) {
            return tid;
        }
        match self
            .cx
            .switches
            .running(unit.cpu, self.cx.time_conv.tsc_to_ns(tsc))
        {
            Some(tid) => {
                stats.attributed_by_time += 1;
                tid
            }
            None => {
                stats.unattributed_runs += 1;
                -1
            }
        }
    }

    /// Starts a run for whoever wrote the data at the decoder's position.
    fn start_run(&mut self, unit: &Unit, dec: &mut Decoder, out: &mut Builder, stats: &mut Stats) {
        let tsc = dec.time().map_or(out.last_tsc, |t| t.0);
        let mut tid = self.attribute(unit, dec.offset(), tsc, stats);
        let exec = self.cx.space.exec_time.get(&self.cx.space.pid_of(tid));
        if tid >= 0 && exec.is_some_and(|&t| self.cx.time_conv.tsc_to_ns(tsc) < t) {
            stats.pre_exec_runs += 1;
            tid = -1;
        }
        out.start_run(tid);
        dec.set_image(self.image(out.pid));
    }

    /// The libipt block/event loop over one unit.
    fn run(&mut self, unit: &Unit, dec: &mut Decoder, out: &mut Builder, stats: &mut Stats) {
        let mut status = dec.sync_forward();
        stats.unsynced_bytes += if status.is_ok() {
            dec.sync_offset()
        } else {
            unit.len() as u64
        };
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
                    if let Some(stop) = unit.stop_ip.filter(|_| tail && block.ninsn > 0) {
                        if block.ip == stop {
                            break;
                        }
                        if (block.ip..=block.end_ip).contains(&stop) {
                            // Straight-line code up to the stop; its final branch is the next unit's.
                            block.iclass = ipt::iclass::OTHER;
                            out.block(&block, dec.time().map_or(0, |t| t.0), stats);
                            break;
                        }
                    }
                    // A block can carry valid instructions even when an error follows.
                    if block.ninsn > 0 {
                        let tsc = dec.time().map_or(0, |t| t.0);
                        out.block(&block, tsc, stats);
                    }
                }
                Err(e) if -e == ipt::err::EOS => break,
                Err(e) => {
                    // Errors in runs that are dropped anyway do not matter.
                    if out.tid >= 0 {
                        *stats.errors.entry(-e).or_default() += 1;
                        let ip = if block.ninsn > 0 {
                            block.end_ip
                        } else {
                            block.ip
                        };
                        if let Some(hit) = out.space.resolve(out.pid, ip) {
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

    fn event(
        &mut self,
        unit: &Unit,
        dec: &mut Decoder,
        ev: &Event,
        out: &mut Builder,
        stats: &mut Stats,
    ) {
        let ts = if ev.has_tsc() { ev.tsc } else { 0 };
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
                out.push(Element {
                    ts,
                    item: Item::Pause,
                });
            }
            ipt::ev::ASYNC_BRANCH => {
                // The interrupted element ends here, whether or not it was flushed.
                let (from, _to) = ev.async_branch();
                out.flush();
                if let Some(Element {
                    item: Item::Code(c),
                    ..
                }) = out.run.last_mut()
                {
                    c.end = End::Interrupt { ret: from };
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
    pid: i32,
    range: Range<u64>,
    func: Option<FuncKey>,
    /// Key of `range.start`.
    base: FuncKey,
}

/// Accumulates blocks into elements and runs into timed chunks.
struct Builder<'a> {
    space: &'a AddrSpace,
    cpu: i32,
    tid: i32,
    pid: i32,
    /// Observed, not yet timed elements of the current run.
    run: Vec<Element>,
    /// Data was lost before the next run starts; tell that run's thread.
    pending_loss: Option<Loss>,
    timer: Timer,
    chunks: Vec<Chunk>,
    /// The element being extended, and the runtime range of its function.
    cur: Option<(Element, Range<u64>)>,
    last_func: Option<Resolved>,
    last_tsc: u64,
    elements: u64,
    runs: u64,
}

impl<'a> Builder<'a> {
    fn new(space: &'a AddrSpace, cpu: i32, timer: Timer) -> Self {
        Builder {
            space,
            cpu,
            tid: -1,
            pid: -1,
            run: vec![],
            pending_loss: None,
            timer,
            chunks: vec![],
            cur: None,
            last_func: None,
            last_tsc: 0,
            elements: 0,
            runs: 0,
        }
    }

    /// Ends the current run and starts one for `tid` (-1: unknown, dropped).
    fn start_run(&mut self, tid: i32) {
        self.end_run(None);
        self.tid = tid;
        self.pid = if tid >= 0 { self.space.pid_of(tid) } else { -1 };
        self.runs += (tid >= 0) as u64;
        if let Some(loss) = self.pending_loss.take() {
            self.push(Element {
                ts: self.last_tsc,
                item: Item::Lost(loss),
            });
        }
    }

    /// Times the current run and hands it out. `next_raw` is the raw time
    /// where it ends, if known.
    fn end_run(&mut self, next_raw: Option<u64>) {
        self.flush();
        if self.run.is_empty() {
            return;
        }
        let mut elements = std::mem::take(&mut self.run);
        self.timer.finish(&mut elements, next_raw);
        if self.tid >= 0 {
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
            kernel: false,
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
            (
                f.func,
                FuncKey {
                    bin: f.base.bin,
                    addr: f.base.addr + (ip - f.range.start),
                },
                f.range.clone(),
            )
        };
        if let Some(f) = self
            .last_func
            .as_ref()
            .filter(|f| f.pid == self.pid && f.range.contains(&ip))
        {
            return at(f);
        }
        let Some(hit) = self.space.resolve(self.pid, ip) else {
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
                    pid: self.pid,
                    range: lo..lo + (s.end - s.start),
                    func: Some(FuncKey { bin, addr: s.owner }),
                    base: FuncKey { bin, addr: s.start },
                }
            }
            None => Resolved {
                pid: self.pid,
                range: hit.map.start..hit.map.end,
                func: None,
                base: FuncKey {
                    bin,
                    addr: hit.elf_addr - (ip - hit.map.start),
                },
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
                x86::classify(self.space.code(self.pid, b.end_ip, 15)?)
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
            ipt::iclass::ERROR => match decoded() {
                Some((Branch::Call, len)) => End::Call {
                    ret: b.end_ip + len as u64,
                },
                Some((Branch::Ret, _)) => End::Ret,
                _ => End::Next,
            },
            _ => End::Next,
        }
    }
}
