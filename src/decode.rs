//! Intel PT -> per-thread runs of elements, one cpu stream at a time.
//!
//! perf writes one AUX stream per cpu. Tracing for a task stops when it is
//! scheduled out and restarts (TIP.PGE) when a traced task runs again, so the
//! stream is cut into runs at each restart; the thread of a run comes from the
//! context-switch sideband.

use crate::addrspace::{AddrSpace, FuncKey};
use crate::ipt::{self, Block, Decoder, Event, ImageCache, ImageHandle, Params};
use crate::perf::{self, PerfData, TimeConv};
use crate::stack::{Code, Element, End, Item, Loss};
use crate::timing::{self, Clock, Timer};
use crate::util::{Context as _, Mmap, Result};
use std::io::Write;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use crate::x86::{self, Branch};
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

/// One cpu's AUX stream, as contiguous segments (a gap between segments is
/// data perf lost).
#[derive(Debug, Clone)]
pub struct Stream {
    pub cpu: i32,
    /// Set when perf used per-thread buffers: the whole stream is this thread.
    pub tid: Option<i32>,
    /// File ranges of each contiguous segment.
    segments: Vec<Vec<Range<usize>>>,
    pub truncated: u64,
}

pub fn streams(perf: &PerfData) -> Vec<Stream> {
    let per_cpu = perf.pt.map_or(true, |p| p.per_cpu_mmaps);
    let mut by_key: BTreeMap<(i32, i32), Vec<&perf::AuxChunk>> = BTreeMap::new();
    for c in &perf.chunks {
        let key = if per_cpu { (c.cpu, -1) } else { (-1, c.tid) };
        by_key.entry(key).or_default().push(c);
    }
    let truncated: HashMap<i32, u64> = perf.records.iter().fold(HashMap::new(), |mut m, r| {
        if let perf::Event::Aux { flags, .. } = r.event {
            if flags & perf::AUX_FLAG_TRUNCATED != 0 {
                *m.entry(if per_cpu { r.id.cpu as i32 } else { r.id.tid }).or_default() += 1;
            }
        }
        m
    });
    by_key
        .into_iter()
        .map(|((cpu, tid), mut chunks)| {
            chunks.sort_by_key(|c| c.offset);
            let mut segments: Vec<Vec<Range<usize>>> = vec![];
            let mut next_offset = None;
            for c in chunks {
                if next_offset != Some(c.offset) {
                    segments.push(vec![]);
                }
                segments.last_mut().unwrap().push(c.data.clone());
                next_offset = Some(c.offset + c.data.len() as u64);
            }
            let key = if per_cpu { cpu } else { tid };
            Stream { cpu, tid: (!per_cpu).then_some(tid), segments, truncated: truncated.get(&key).copied().unwrap_or(0) }
        })
        .collect()
}

/// Which thread runs on each cpu over time (perf clock), from switch records.
#[derive(Default)]
pub struct Switches {
    by_cpu: HashMap<i32, Vec<(u64, i32)>>,
}

impl Switches {
    pub fn new(perf: &PerfData) -> Switches {
        let mut by_cpu: HashMap<i32, Vec<(u64, i32)>> = HashMap::new();
        for r in &perf.records {
            let tid = match r.event {
                perf::Event::Switch { out: false, .. } | perf::Event::ItraceStart { .. } => r.id.tid,
                perf::Event::Switch { out: true, other_tid, .. } if other_tid >= 0 => other_tid,
                _ => continue,
            };
            by_cpu.entry(r.id.cpu as i32).or_default().push((r.id.time, tid));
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
        mtc_freq: perf.mtc_freq(),
        nom_freq: pt.max_nonturbo_ratio,
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub streams: u64,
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
    /// Restarts where no traced thread was running per the sideband.
    pub unattributed_runs: u64,
    /// libipt error code -> count.
    pub errors: BTreeMap<i32, u64>,
    /// (binary, elf address, error code) -> count.
    pub error_sites: HashMap<(u32, u64, i32), u64>,
    pub unresolved_ips: u64,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.streams += o.streams;
        self.bytes += o.bytes;
        self.gaps += o.gaps;
        self.truncated += o.truncated;
        self.blocks += o.blocks;
        self.insns += o.insns;
        self.elements += o.elements;
        self.runs += o.runs;
        self.unsynced_bytes += o.unsynced_bytes;
        self.overflows += o.overflows;
        self.unattributed_runs += o.unattributed_runs;
        for (k, v) in &o.errors {
            *self.errors.entry(*k).or_default() += v;
        }
        for (k, v) in &o.error_sites {
            *self.error_sites.entry(*k).or_default() += v;
        }
        self.unresolved_ips += o.unresolved_ips;
    }
}

/// Timed elements of one thread from one cpu, in execution order. A thread's
/// chunks are ordered by their first timestamp (it runs on one cpu at a time).
pub struct Chunk {
    pub tid: i32,
    pub cpu: i32,
    pub elements: Vec<Element>,
}

/// Elements per chunk: bounds memory per stream.
const CHUNK_ELEMENTS: usize = 16 * 1024;

/// How long after a restart we look for the thread switch that caused it:
/// the restart's timestamp can be stale by up to an MTC period.
const ATTRIBUTION_SLACK_NS: u64 = 2_000;

pub struct Context<'a> {
    pub perf: &'a PerfData,
    pub space: &'a AddrSpace,
    pub switches: &'a Switches,
    pub params: Params,
    pub time_conv: TimeConv,
    pub clock: Clock,
    /// Where multi-piece segments are staged as files for libipt.
    pub scratch_dir: PathBuf,
}

/// Decodes one stream. libipt's section cache (with its decoded-block cache)
/// and one image per process live as long as this.
pub struct Worker<'a> {
    images: HashMap<i32, ImageHandle>,
    cache: ImageCache,
    cx: &'a Context<'a>,
}

impl<'a> Worker<'a> {
    pub fn new(cx: &'a Context<'a>) -> Self {
        Worker { images: HashMap::new(), cache: ImageCache::new(), cx }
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

    /// Decodes one stream, sending chunks to `tx` as they are ready.
    pub fn decode(&mut self, stream: &Stream, tx: SyncSender<Chunk>) -> (Stats, timing::Stats) {
        let mut out = Builder::new(self.cx.space, stream.cpu, Timer::new(self.cx.clock), tx);
        out.fixed_tid = stream.tid;
        let mut stats = Stats { streams: 1, truncated: stream.truncated, ..Default::default() };
        for (i, segment) in stream.segments.iter().enumerate() {
            if i > 0 {
                stats.gaps += 1;
                out.lost(out.last_tsc, Loss::Missing);
            }
            let staged;
            let buf: &[u8] = if let [piece] = segment.as_slice() {
                &self.cx.perf.map[piece.clone()]
            } else {
                match self.stage(stream.cpu, i, segment) {
                    Ok(m) => {
                        staged = m;
                        &staged
                    }
                    Err(e) => {
                        eprintln!("warning: cpu {}: {e}", stream.cpu);
                        out.lost(out.last_tsc, Loss::Missing);
                        continue;
                    }
                }
            };
            stats.bytes += buf.len() as u64;
            if let Some(mut dec) = Decoder::new(buf, &self.cx.params) {
                self.run(&mut dec, &mut out, &mut stats);
            };
        }
        out.start_run(None);
        stats.elements = out.elements;
        stats.runs = out.runs;
        (stats, out.timer.stats)
    }

    /// libipt needs one contiguous buffer, but a stream's chunks are spread
    /// over perf.data. Concatenate them into a file and map it, so the data
    /// lives in the page cache instead of process memory.
    fn stage(&self, cpu: i32, segment: usize, pieces: &[Range<usize>]) -> Result<Mmap> {
        let path = self.cx.scratch_dir.join(format!(".pt-stream-{}-{cpu}-{segment}", std::process::id()));
        let mut f = std::io::BufWriter::new(std::fs::File::create(&path).context(|| format!("create {}", path.display()))?);
        for p in pieces {
            f.write_all(&self.cx.perf.map[p.clone()])?;
        }
        drop(f);
        let map = Mmap::open(&path);
        let _ = std::fs::remove_file(&path); // the mapping keeps the data alive
        map
    }
    /// The thread that a restart at raw time `tsc` and address `ip` belongs to.
    fn attribute(&self, cpu: i32, tsc: u64, ip: u64) -> Option<i32> {
        let t = self.cx.time_conv.tsc_to_ns(tsc);
        let candidates = [t + ATTRIBUTION_SLACK_NS, t].map(|t| self.cx.switches.running(cpu, t));
        let maps = |tid: i32| self.cx.space.resolve(self.cx.space.pid_of(tid), ip).is_some();
        candidates.iter().flatten().copied().find(|&tid| maps(tid)).or(candidates[0])
    }

    /// After (re)synchronizing: who is running now, and their image.
    fn synced(&mut self, dec: &mut Decoder, out: &mut Builder, stats: &mut Stats) {
        let tid = match out.fixed_tid {
            Some(tid) => Some(tid),
            None => dec.time().and_then(|(tsc, ..)| self.cx.switches.running(out.cpu, self.cx.time_conv.tsc_to_ns(tsc))),
        };
        if tid.is_none() {
            stats.unattributed_runs += 1;
        }
        let tid = tid.unwrap_or(-1);
        if out.tid != Some(tid) {
            out.start_run(Some(tid));
        }
        dec.set_image(self.image(out.pid));
    }

    /// The libipt block/event loop over one contiguous buffer.
    fn run(&mut self, dec: &mut Decoder, out: &mut Builder, stats: &mut Stats) {
        let mut status = dec.sync_forward();
        stats.unsynced_bytes += dec.sync_offset();
        if status.is_ok() {
            self.synced(dec, out, stats);
        }
        let mut block = Block::zeroed();
        let mut event = Event::zeroed();
        loop {
            match status {
                Ok(flags) if flags & ipt::PTS_EVENT_PENDING != 0 => {
                    status = dec.event(&mut event);
                    if status.is_ok() {
                        if let Some(pid) = self.event(&event, out, stats) {
                            dec.set_image(self.image(pid));
                        }
                    }
                }
                Ok(flags) if flags & ipt::PTS_EOS != 0 => break,
                Ok(_) => {
                    block.ninsn = 0;
                    status = dec.next_block(&mut block);
                    // A block can carry valid instructions even when an error follows.
                    if block.ninsn > 0 {
                        let tsc = dec.time().map_or(0, |t| t.0);
                        out.block(&block, tsc, stats);
                    }
                }
                Err(e) if -e == ipt::err::EOS => break,
                Err(e) => {
                    *stats.errors.entry(-e).or_default() += 1;
                    let ip = if block.ninsn > 0 { block.end_ip } else { block.ip };
                    if let Some(hit) = out.space.resolve(out.pid, ip) {
                        *stats.error_sites.entry((hit.map.bin, hit.elf_addr, -e)).or_default() += 1;
                    }
                    out.lost(out.last_tsc, Loss::Decode(-e));
                    let before = dec.offset();
                    status = dec.sync_forward();
                    stats.unsynced_bytes += dec.sync_offset().saturating_sub(before);
                    if status.is_ok() {
                        self.synced(dec, out, stats);
                    }
                }
            }
        }
    }

    /// Handles a decoder event; returns a pid whose image must be loaded.
    fn event(&mut self, ev: &Event, out: &mut Builder, stats: &mut Stats) -> Option<i32> {
        let ts = if ev.has_tsc() { ev.tsc } else { 0 };
        if ts != 0 {
            out.last_tsc = ts;
        }
        match ev.kind {
            ipt::ev::ENABLED => {
                // Every restart starts a new run, even for the same thread: it
                // may have run on another cpu meanwhile, and runs are what get
                // ordered across cpus.
                let (ip, _) = ev.enabled();
                let tid = out.fixed_tid.or_else(|| self.attribute(out.cpu, out.last_tsc, ip)).unwrap_or_else(|| {
                    stats.unattributed_runs += 1;
                    -1
                });
                out.start_run(Some(tid));
                out.push(Element { ts, item: Item::Resume });
                return Some(out.pid);
            }
            ipt::ev::DISABLED | ipt::ev::ASYNC_DISABLED | ipt::ev::STOP => {
                out.flush();
                out.push(Element { ts, item: Item::Pause });
            }
            ipt::ev::ASYNC_BRANCH => {
                // The interrupted element ends here, whether or not it was flushed.
                let (from, _to) = ev.async_branch();
                out.flush();
                if let Some(Element { item: Item::Code(c), .. }) = out.pending.last_mut() {
                    c.end = End::Interrupt { ret: from };
                }
            }
            ipt::ev::OVERFLOW => {
                stats.overflows += 1;
                out.lost(ts, Loss::Overflow);
            }
            _ => {}
        }
        None
    }
}

/// Accumulates blocks into elements, times them, and sends them in chunks.
struct Builder<'a> {
    space: &'a AddrSpace,
    cpu: i32,
    fixed_tid: Option<i32>,
    tid: Option<i32>,
    pid: i32,
    /// Observed, not yet timed elements of the current run.
    pending: Vec<Element>,
    timer: Timer,
    tx: SyncSender<Chunk>,
    /// The element being extended, and the runtime range of its function.
    cur: Option<(Element, Range<u64>)>,
    last_tsc: u64,
    elements: u64,
    runs: u64,
}

impl<'a> Builder<'a> {
    fn new(space: &'a AddrSpace, cpu: i32, timer: Timer, tx: SyncSender<Chunk>) -> Self {
        Builder {
            space,
            cpu,
            fixed_tid: None,
            tid: None,
            pid: -1,
            pending: Vec::with_capacity(CHUNK_ELEMENTS),
            timer,
            tx,
            cur: None,
            last_tsc: 0,
            elements: 0,
            runs: 0,
        }
    }

    /// Ends the current run (sending everything) and starts one for `tid`.
    fn start_run(&mut self, tid: Option<i32>) {
        self.flush();
        self.send(true);
        self.tid = tid;
        self.pid = tid.map_or(-1, |t| self.space.pid_of(t));
        self.runs += tid.is_some() as u64;
    }

    fn push(&mut self, mut e: Element) {
        if self.pending.len() >= CHUNK_ELEMENTS {
            self.send(false);
        }
        self.timer.observe(&mut e);
        self.pending.push(e);
        self.elements += 1;
    }

    /// Times and sends pending elements: all of them at the end of a run,
    /// otherwise up to the last point where the timing anchor is known.
    fn send(&mut self, end_of_run: bool) {
        let mut cut = if end_of_run { self.pending.len() } else { timing::cut_point(&self.pending) };
        if cut == 0 {
            if self.pending.len() < 4 * CHUNK_ELEMENTS {
                return;
            }
            cut = self.pending.len(); // one huge timestamp group: give up the anchor
        }
        let mut head: Vec<Element> = self.pending.drain(..cut).collect();
        let next_raw = self.pending.first().map(|e| e.ts);
        self.timer.finish(&mut head, next_raw);
        if let Some(tid) = self.tid.filter(|&t| t >= 0) {
            // The receiver only goes away on a fatal error elsewhere.
            let _ = self.tx.send(Chunk { tid, cpu: self.cpu, elements: head });
        }
    }

    fn flush(&mut self) {
        if let Some((e, _)) = self.cur.take() {
            self.push(e);
        }
    }

    fn lost(&mut self, ts: u64, loss: Loss) {
        self.flush();
        self.push(Element { ts, item: Item::Lost(loss) });
    }

    fn block(&mut self, b: &Block, tsc: u64, stats: &mut Stats) {
        stats.blocks += 1;
        stats.insns += b.ninsn as u64;
        let end = self.block_end(b);
        if let Some((Element { item: Item::Code(c), .. }, range)) = &mut self.cur {
            if c.end == End::Next && range.contains(&b.ip) {
                c.ninsn += b.ninsn as u32;
                c.end = end;
                self.last_tsc = tsc;
                return;
            }
        }
        self.flush();
        let (func, entry, range) = match self.space.resolve(self.pid, b.ip) {
            Some(hit) => {
                let entry = FuncKey { bin: hit.map.bin, addr: hit.elf_addr };
                match hit.bin.symbols.lookup(hit.elf_addr) {
                    Some(f) => {
                        let lo = b.ip - (hit.elf_addr - f.start);
                        (Some(FuncKey { bin: hit.map.bin, addr: f.owner }), entry, lo..lo + (f.end - f.start))
                    }
                    None => (None, entry, hit.map.start..hit.map.end),
                }
            }
            None => {
                stats.unresolved_ips += 1;
                (None, FuncKey { bin: u32::MAX, addr: b.ip }, b.ip..b.ip + 1)
            }
        };
        let code = Code { func, entry, ip: b.ip, ninsn: b.ninsn as u32, end, kernel: false };
        // The block started executing around the previous reading.
        let ts = if self.last_tsc != 0 { self.last_tsc } else { tsc };
        self.cur = Some((Element { ts, item: Item::Code(code) }, range));
        self.last_tsc = tsc;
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
                Some((Branch::Call, len)) => End::Call { ret: b.end_ip + len as u64 },
                _ => End::Call { ret: 0 },
            },
            ipt::iclass::RETURN => End::Ret,
            ipt::iclass::FAR_CALL => End::Syscall { ret: decoded().map_or(0, |(_, len)| b.end_ip + len as u64) },
            ipt::iclass::FAR_RETURN => End::Iret,
            ipt::iclass::ERROR => match decoded() {
                Some((Branch::Call, len)) => End::Call { ret: b.end_ip + len as u64 },
                Some((Branch::Ret, _)) => End::Ret,
                _ => End::Next,
            },
            _ => End::Next,
        }
    }
}
