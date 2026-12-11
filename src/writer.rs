//! Streaming Perfetto output: the system trace, then PT slices written as the
//! stack builders produce them. Memory grows with the number of threads,
//! functions and losses, not with the number of slices.

use crate::addrspace::{AddrSpace, FuncKey};
use crate::proto::Encoder;
use crate::stack::{Loss, Sink, Slice};
use crate::util::FastMap;
use crate::util::{Context, Result};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

const SEQ_INCREMENTAL_STATE_CLEARED: u64 = 1;
const SEQ_NEEDS_INCREMENTAL_STATE: u64 = 2;
const SLICE_BEGIN: u64 = 1;
const SLICE_END: u64 = 2;
/// Slice categories: user code, kernel code.
const USER_IID: u64 = 1;
const KERNEL_IID: u64 = 2;
pub const USER_CATEGORY: &str = "user";
pub const KERNEL_CATEGORY: &str = "kernel";
/// Sequence ids: one for the loss track, then one per thread.
const LOSS_SEQUENCE: u64 = 0x5054_0000;
const THREAD_UUID_BASE: u64 = 0x5054_0000_0000_0000;
const PT_TRACK_UUID_BASE: u64 = 0x5055_0000_0000_0000;
const LOSS_TRACK_UUID: u64 = 0x5054_FFFF_FFFF_FFFF;

/// Field numbers in perfetto's trace protos (protos/perfetto/trace/).
mod field {
    pub const TRACE_PACKET: u32 = 1;
    pub mod packet {
        pub const TIMESTAMP: u32 = 8;
        pub const SEQUENCE_ID: u32 = 10;
        pub const TRACK_EVENT: u32 = 11;
        pub const INTERNED_DATA: u32 = 12;
        pub const SEQUENCE_FLAGS: u32 = 13;
        pub const DEFAULTS: u32 = 59;
        pub const TRACK_DESCRIPTOR: u32 = 60;
    }
    /// `TrackEvent`; `TRACK_UUID` is also `TrackEventDefaults.track_uuid`.
    pub mod event {
        pub const CATEGORY_IIDS: u32 = 3;
        pub const DEBUG_ANNOTATIONS: u32 = 4;
        pub const TYPE: u32 = 9;
        pub const NAME_IID: u32 = 10;
        pub const TRACK_UUID: u32 = 11;
        pub const NAME: u32 = 23;
    }
    /// `TracePacketDefaults`.
    pub mod defaults {
        pub const TRACK_EVENT: u32 = 11;
    }
    pub mod track {
        pub const UUID: u32 = 1;
        pub const NAME: u32 = 2;
        pub const THREAD: u32 = 4;
        pub const PARENT_UUID: u32 = 5;
    }
    pub mod thread {
        pub const PID: u32 = 1;
        pub const TID: u32 = 2;
        pub const NAME: u32 = 5;
    }
    pub mod interned {
        pub const CATEGORIES: u32 = 1;
        pub const NAMES: u32 = 2;
        /// `EventCategory` and `EventName`.
        pub const IID: u32 = 1;
        pub const NAME: u32 = 2;
    }
    pub mod annotation {
        pub const STRING_VALUE: u32 = 6;
        pub const NAME: u32 = 10;
    }
}
use field::{annotation, event, interned, packet, thread, track};

/// A frame the writer has been told about but may not have written yet.
struct Open {
    func: FuncKey,
    ts: u64,
    written: bool,
}

struct ThreadOut {
    seq: u64,
    /// Bit per name iid already interned on this thread's sequence.
    interned: Vec<u64>,
    open: Vec<Open>,
}

pub struct TraceWriter<'a> {
    out: PathBuf,
    tmp: PathBuf,
    w: Output,
    space: &'a AddrSpace,
    min_dur: u64,
    /// Reused packet buffer.
    scratch: Encoder,
    /// Global name iids (the same function has the same iid on every sequence).
    names: FastMap<FuncKey, u64>,
    threads: Vec<ThreadOut>,
    thread_index: FastMap<i32, usize>,
    /// The last thread looked up: consecutive events are mostly one thread's.
    last: Option<(i32, usize)>,
    /// First write error; reported by `finish`.
    error: Option<std::io::Error>,
    pub slices: u64,
    pub dropped_short: u64,
    /// Written at the end, merged where they overlap.
    losses: Vec<Lost>,
}

impl<'a> TraceWriter<'a> {
    /// Starts `out` (gzip if it ends in .gz) with the system trace, if any.
    /// Serialized `Trace` messages concatenate, so merging is appending.
    pub fn create(
        out: &Path,
        system: Option<&Path>,
        space: &'a AddrSpace,
        min_dur: u64,
    ) -> Result<Self> {
        let tmp = out.with_extension("tmp");
        let file = File::create(&tmp).context(|| format!("create {}", tmp.display()))?;
        let mut w = if out.extension().is_some_and(|e| e == "gz") {
            Output::Gzip(ParallelGz::new(file))
        } else {
            Output::Plain(BufWriter::new(file))
        };
        if let Some(sys) = system {
            copy_trace(sys, &mut w).context(|| format!("copy {}", sys.display()))?;
        }
        let mut tw = TraceWriter {
            out: out.to_path_buf(),
            tmp,
            w,
            space,
            min_dur,
            scratch: Encoder::new(),
            names: FastMap::default(),
            threads: vec![],
            thread_index: FastMap::default(),
            last: None,
            error: None,
            slices: 0,
            dropped_short: 0,
            losses: vec![],
        };
        tw.packet(LOSS_SEQUENCE, |p| {
            p.uint(packet::SEQUENCE_FLAGS, SEQ_INCREMENTAL_STATE_CLEARED);
            p.message(packet::TRACK_DESCRIPTOR, |t| {
                t.uint(track::UUID, LOSS_TRACK_UUID)
                    .str(track::NAME, "Intel PT trace loss");
            });
        });
        Ok(tw)
    }

    /// The loss track: one slice per stretch of time with data lost (on any
    /// thread), named by cause; threads and details in its args.
    fn write_losses(&mut self) {
        for m in merge_losses(std::mem::take(&mut self.losses)) {
            self.packet(LOSS_SEQUENCE, |p| {
                p.uint(packet::TIMESTAMP, m.begin);
                p.message(packet::TRACK_EVENT, |e| {
                    e.uint(event::TYPE, SLICE_BEGIN)
                        .uint(event::TRACK_UUID, LOSS_TRACK_UUID)
                        .str(event::NAME, &m.name);
                    for (key, value) in [
                        ("threads", &m.threads),
                        ("losses", &m.count.to_string()),
                        ("detail", &m.detail),
                    ] {
                        e.message(event::DEBUG_ANNOTATIONS, |a| {
                            a.str(annotation::NAME, key)
                                .str(annotation::STRING_VALUE, value);
                        });
                    }
                });
            });
            self.packet(LOSS_SEQUENCE, |p| {
                p.uint(packet::TIMESTAMP, m.end);
                p.message(packet::TRACK_EVENT, |e| {
                    e.uint(event::TYPE, SLICE_END)
                        .uint(event::TRACK_UUID, LOSS_TRACK_UUID);
                });
            });
        }
    }

    /// Flushes and atomically moves the file into place.
    pub fn finish(mut self) -> Result<()> {
        self.write_losses();
        if let Some(e) = self.error.take() {
            return Err(e).context(|| format!("write {}", self.tmp.display()));
        }
        self.w
            .finish()
            .context(|| format!("write {}", self.tmp.display()))?;
        std::fs::rename(&self.tmp, &self.out)
            .context(|| format!("rename to {}", self.out.display()))?;
        Ok(())
    }

    /// Appends one TracePacket (field 1 of `Trace`) on sequence `seq`.
    fn packet(&mut self, seq: u64, f: impl FnOnce(&mut Encoder)) {
        let mut trace = std::mem::take(&mut self.scratch);
        trace.buf.clear();
        trace.message(field::TRACE_PACKET, |p| {
            p.uint(packet::SEQUENCE_ID, seq);
            f(p);
        });
        if self.error.is_none() {
            if let Err(e) = self.w.write_all(&trace.buf) {
                self.error = Some(e);
            }
        }
        self.scratch = trace;
    }

    /// Index of a thread's output, starting its sequence on first use: its
    /// track (also the default track of its events) and interned category.
    fn thread(&mut self, tid: i32) -> usize {
        if let Some((last_tid, i)) = self.last {
            if last_tid == tid {
                return i;
            }
        }
        let i = match self.thread_index.get(&tid) {
            Some(&i) => i,
            None => self.new_thread(tid),
        };
        self.last = Some((tid, i));
        i
    }

    fn new_thread(&mut self, tid: i32) -> usize {
        let seq = LOSS_SEQUENCE + 1 + self.threads.len() as u64;
        let thread_uuid = THREAD_UUID_BASE | tid as u32 as u64;
        let uuid = PT_TRACK_UUID_BASE | tid as u32 as u64;
        let pid = self.space.pid_of(tid);
        let name = if tid <= crate::decode::IDLE_BASE {
            // Per-cpu idle task (tid 0 everywhere): its own track.
            format!("swapper/{}", crate::decode::IDLE_BASE - tid)
        } else {
            let name = self.space.thread_names.get(&tid);
            name.cloned().unwrap_or_else(|| tid.to_string())
        };
        self.packet(seq, |p| {
            p.uint(packet::SEQUENCE_FLAGS, SEQ_INCREMENTAL_STATE_CLEARED);
            p.message(packet::TRACK_DESCRIPTOR, |t| {
                t.uint(track::UUID, thread_uuid);
                if tid <= crate::decode::IDLE_BASE {
                    t.str(track::NAME, &name);
                } else {
                    t.message(track::THREAD, |th| {
                        th.int(thread::PID, pid as i64)
                            .int(thread::TID, tid as i64)
                            .str(thread::NAME, &name);
                    });
                }
            });
        });
        // The slices go on a child track named like the thread: the system
        // trace puts the thread's syscalls on the thread track itself, and
        // kernel slices interleaved with those would not nest.
        self.packet(seq, |p| {
            p.message(packet::TRACK_DESCRIPTOR, |t| {
                t.uint(track::UUID, uuid)
                    .str(track::NAME, &name)
                    .uint(track::PARENT_UUID, thread_uuid);
            });
            p.message(packet::DEFAULTS, |defaults| {
                defaults.message(field::defaults::TRACK_EVENT, |te| {
                    te.uint(event::TRACK_UUID, uuid);
                });
            });
            p.message(packet::INTERNED_DATA, |data| {
                data.message(interned::CATEGORIES, |c| {
                    c.uint(interned::IID, USER_IID)
                        .str(interned::NAME, USER_CATEGORY);
                });
                data.message(interned::CATEGORIES, |c| {
                    c.uint(interned::IID, KERNEL_IID)
                        .str(interned::NAME, KERNEL_CATEGORY);
                });
            });
        });
        self.threads.push(ThreadOut {
            seq,
            interned: vec![],
            open: vec![],
        });
        self.thread_index.insert(tid, self.threads.len() - 1);
        self.threads.len() - 1
    }

    fn write_begin(&mut self, ti: usize, func: FuncKey, ts: u64) {
        let next_iid = self.names.len() as u64 + 1;
        let iid = *self.names.entry(func).or_insert(next_iid);
        let t = &mut self.threads[ti];
        let (word, bit) = ((iid / 64) as usize, 1u64 << (iid % 64));
        if t.interned.len() <= word {
            t.interned.resize(word + 1, 0);
        }
        let new_name = t.interned[word] & bit == 0;
        t.interned[word] |= bit;
        let seq = t.seq;
        let name = new_name.then(|| self.space.func_name(func));
        let category = if self.space.is_kernel_bin(func.bin) {
            KERNEL_IID
        } else {
            USER_IID
        };
        self.packet(seq, |p| {
            p.uint(packet::TIMESTAMP, ts)
                .uint(packet::SEQUENCE_FLAGS, SEQ_NEEDS_INCREMENTAL_STATE);
            if let Some(name) = &name {
                p.message(packet::INTERNED_DATA, |data| {
                    data.message(interned::NAMES, |n| {
                        n.uint(interned::IID, iid).str(interned::NAME, name);
                    });
                });
            }
            p.message(packet::TRACK_EVENT, |e| {
                e.uint(event::TYPE, SLICE_BEGIN)
                    .uint(event::NAME_IID, iid)
                    .uint(event::CATEGORY_IIDS, category);
            });
        });
    }

    fn write_end(&mut self, ti: usize, ts: u64) {
        let seq = self.threads[ti].seq;
        self.packet(seq, |p| {
            p.uint(packet::TIMESTAMP, ts)
                .uint(packet::SEQUENCE_FLAGS, SEQ_NEEDS_INCREMENTAL_STATE);
            p.message(packet::TRACK_EVENT, |e| {
                e.uint(event::TYPE, SLICE_END);
            });
        });
    }
}

impl Sink for TraceWriter<'_> {
    fn begin(&mut self, tid: i32, func: FuncKey, ts: u64) {
        let ti = self.thread(tid);
        let written = self.min_dur == 0;
        if written {
            self.write_begin(ti, func, ts);
        }
        self.threads[ti].open.push(Open { func, ts, written });
    }

    /// Short slices are dropped; a slice is written once it is known to be
    /// long enough, after any of its ancestors that were not yet written.
    fn slice(&mut self, s: &Slice) {
        let ti = self.thread(s.tid);
        let Some(top) = self.threads[ti].open.pop() else {
            return;
        };
        if !top.written {
            if s.end - top.ts < self.min_dur {
                self.dropped_short += 1;
                return;
            }
            // Unwritten frames are always a suffix of the open stack.
            let open = &self.threads[ti].open;
            let first = open.iter().rposition(|o| o.written).map_or(0, |i| i + 1);
            for i in first..open.len() {
                let o = &mut self.threads[ti].open[i];
                o.written = true;
                let (func, ts) = (o.func, o.ts);
                self.write_begin(ti, func, ts);
            }
            self.write_begin(ti, top.func, top.ts);
        }
        self.write_end(ti, s.end);
        self.slices += 1;
    }

    fn loss(&mut self, tid: i32, begin: u64, end: u64, loss: Loss) {
        self.losses.push(Lost {
            begin,
            end: end.max(begin),
            tid,
            loss,
        });
    }
}

/// A sink call, for running the writer on another thread.
pub enum Event {
    Begin(i32, FuncKey, u64),
    Slice(Slice),
    Loss(i32, u64, u64, Loss),
}

impl TraceWriter<'_> {
    pub fn apply(&mut self, e: &Event) {
        match *e {
            Event::Begin(tid, func, ts) => self.begin(tid, func, ts),
            Event::Slice(ref s) => self.slice(s),
            Event::Loss(tid, begin, end, loss) => self.loss(tid, begin, end, loss),
        }
    }
}

enum Output {
    Plain(BufWriter<File>),
    Gzip(ParallelGz),
}

impl Output {
    fn finish(self) -> std::io::Result<()> {
        match self {
            Output::Plain(mut w) => w.flush(),
            Output::Gzip(gz) => gz.finish(),
        }
    }
}

impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Output::Plain(w) => w.write(buf),
            Output::Gzip(gz) => gz.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Gzip on all cpus: the input is cut into blocks that are compressed as
/// independent gzip members, which concatenate into one valid gzip file.
struct ParallelGz {
    block: Vec<u8>,
    jobs: Option<SyncSender<GzJob>>,
    /// Receivers of compressed blocks, in file order.
    order: Option<SyncSender<Receiver<Vec<u8>>>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    writer: Option<std::thread::JoinHandle<std::io::Result<()>>>,
}

const GZ_BLOCK: usize = 4 << 20;

/// A block to compress, and where to send the result.
type GzJob = (Vec<u8>, SyncSender<Vec<u8>>);

impl ParallelGz {
    fn new(file: File) -> ParallelGz {
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        let (jobs, job_rx) = sync_channel::<GzJob>(n);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let threads = (0..n)
            .map(|_| {
                let job_rx = job_rx.clone();
                std::thread::spawn(move || loop {
                    let job = job_rx.lock().unwrap().recv();
                    let Ok((block, done)) = job else { return };
                    let mut gz =
                        GzEncoder::new(Vec::with_capacity(block.len() / 4), Compression::fast());
                    gz.write_all(&block).expect("compressing in memory");
                    let _ = done.send(gz.finish().expect("compressing in memory"));
                })
            })
            .collect();
        let (order, order_rx) = sync_channel::<Receiver<Vec<u8>>>(2 * n);
        let writer = std::thread::spawn(move || {
            let mut file = BufWriter::new(file);
            for rx in order_rx {
                file.write_all(
                    &rx.recv()
                        .map_err(|_| std::io::Error::other("compressor thread died"))?,
                )?;
            }
            file.flush()
        });
        ParallelGz {
            block: Vec::with_capacity(GZ_BLOCK),
            jobs: Some(jobs),
            order: Some(order),
            threads,
            writer: Some(writer),
        }
    }

    fn send_block(&mut self) -> std::io::Result<()> {
        let block = std::mem::replace(&mut self.block, Vec::with_capacity(GZ_BLOCK));
        let (done, result) = sync_channel(1);
        let died = || std::io::Error::other("gzip writer thread stopped");
        self.order
            .as_ref()
            .unwrap()
            .send(result)
            .map_err(|_| died())?;
        self.jobs
            .as_ref()
            .unwrap()
            .send((block, done))
            .map_err(|_| died())
    }

    fn finish(mut self) -> std::io::Result<()> {
        if !self.block.is_empty() {
            self.send_block()?;
        }
        drop(self.jobs.take());
        drop(self.order.take());
        for t in self.threads.drain(..) {
            t.join()
                .map_err(|_| std::io::Error::other("compressor thread panicked"))?;
        }
        self.writer
            .take()
            .unwrap()
            .join()
            .map_err(|_| std::io::Error::other("gzip writer thread panicked"))?
    }
}

impl Write for ParallelGz {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.block.extend_from_slice(buf);
        if self.block.len() >= GZ_BLOCK {
            self.send_block()?;
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn copy_trace(path: &Path, w: &mut dyn Write) -> std::io::Result<()> {
    let mut magic = [0u8; 2];
    let n = File::open(path)?.read(&mut magic)?;
    let file = File::open(path)?;
    if n == 2 && magic == [0x1f, 0x8b] {
        std::io::copy(&mut GzDecoder::new(file), w)?;
    } else {
        std::io::copy(&mut std::io::BufReader::new(file), w)?;
    }
    Ok(())
}

pub fn loss_cause(loss: Loss) -> &'static str {
    match loss {
        Loss::Overflow => "overflow",
        Loss::Truncated => "AUX buffer full",
        Loss::Missing => "AUX data missing",
        Loss::Decode(_) => "decode error",
    }
}

fn loss_detail(loss: Loss) -> String {
    match loss {
        Loss::Overflow => "the cpu's internal PT buffer overflowed".into(),
        Loss::Truncated => "perf's AUX buffer was full".into(),
        Loss::Missing => "bytes missing between AUX chunks".into(),
        Loss::Decode(code) => crate::ipt::errstr(code),
    }
}

/// One slice of the loss track: overlapping or touching losses merged.
#[derive(Debug, PartialEq)]
struct MergedLoss {
    begin: u64,
    end: u64,
    /// Distinct causes, in order of first appearance, comma separated;
    /// likewise `threads` and `detail`.
    name: String,
    threads: String,
    detail: String,
    count: usize,
}

fn merge_losses(mut losses: Vec<Lost>) -> Vec<MergedLoss> {
    losses.sort_by_key(|l| (l.begin, l.end));
    let mut out = vec![];
    let mut rest = &losses[..];
    while let Some(first) = rest.first() {
        let mut end = first.end;
        let n = rest
            .iter()
            .take_while(|l| {
                let overlaps = l.begin <= end;
                if overlaps {
                    end = end.max(l.end);
                }
                overlaps
            })
            .count();
        let (group, tail) = rest.split_at(n);
        let distinct = |f: fn(&Lost) -> String| {
            let mut v: Vec<String> = vec![];
            for s in group.iter().map(f) {
                if !v.contains(&s) {
                    v.push(s);
                }
            }
            v.join(", ")
        };
        out.push(MergedLoss {
            begin: first.begin,
            end,
            name: distinct(|l| loss_cause(l.loss).to_string()),
            threads: distinct(|l| l.tid.to_string()),
            detail: distinct(|l| loss_detail(l.loss)),
            count: n,
        });
        rest = tail;
    }
    out
}

/// Data lost on one thread, from `begin` to `end`.
struct Lost {
    begin: u64,
    end: u64,
    tid: i32,
    loss: Loss,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lost(begin: u64, end: u64, tid: i32, loss: Loss) -> Lost {
        Lost {
            begin,
            end,
            tid,
            loss,
        }
    }

    #[test]
    fn losses_merge_where_they_overlap_or_touch() {
        let merged = merge_losses(vec![
            lost(30, 40, 2, Loss::Truncated),
            lost(10, 20, 1, Loss::Overflow),
            lost(15, 30, 2, Loss::Overflow),
            lost(50, 60, 1, Loss::Missing),
        ]);
        let spans: Vec<_> = merged
            .iter()
            .map(|m| (m.begin, m.end, m.count, m.name.as_str(), m.threads.as_str()))
            .collect();
        assert_eq!(
            spans,
            vec![
                (10, 40, 3, "overflow, AUX buffer full", "1, 2"),
                (50, 60, 1, "AUX data missing", "1"),
            ]
        );
    }

    #[test]
    fn contained_loss_does_not_shorten_the_slice() {
        let merged = merge_losses(vec![
            lost(10, 100, 1, Loss::Overflow),
            lost(20, 30, 2, Loss::Overflow),
        ]);
        assert_eq!((merged.len(), merged[0].end, merged[0].count), (1, 100, 2));
        assert_eq!(merged[0].name, "overflow");
    }
}
