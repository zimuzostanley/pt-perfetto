//! Streaming Perfetto output: the system trace, then PT slices written as the
//! stack builders produce them. Memory use does not grow with trace length.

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
            p.uint(13, SEQ_INCREMENTAL_STATE_CLEARED);
            p.message(60, |t| {
                t.uint(1, LOSS_TRACK_UUID).str(2, "Intel PT trace loss");
            });
        });
        Ok(tw)
    }

    /// The loss track: one slice per stretch of time with data lost (on any
    /// thread), named by cause; threads and details in its args.
    fn write_losses(&mut self) {
        let mut losses = std::mem::take(&mut self.losses);
        losses.sort_by_key(|l| (l.begin, l.end));
        let mut i = 0;
        while i < losses.len() {
            let mut end = losses[i].end;
            let mut j = i + 1;
            while j < losses.len() && losses[j].begin <= end {
                end = end.max(losses[j].end);
                j += 1;
            }
            let group = &losses[i..j];
            let distinct = |f: &dyn Fn(&Lost) -> Option<String>| {
                let mut v: Vec<String> = vec![];
                for s in group.iter().filter_map(f) {
                    if !v.contains(&s) {
                        v.push(s);
                    }
                }
                v.join(", ")
            };
            let name = distinct(&|l| Some(loss_cause(l.loss).to_string()));
            let threads = distinct(&|l| Some(l.tid.to_string()));
            let details = distinct(&|l| loss_detail(l.loss));
            let begin = group[0].begin;
            self.packet(LOSS_SEQUENCE, |p| {
                p.uint(8, begin);
                p.message(11, |e| {
                    e.uint(9, SLICE_BEGIN)
                        .uint(11, LOSS_TRACK_UUID)
                        .str(23, &name);
                    let mut arg = |k: &str, v: &str| {
                        e.message(4, |a| {
                            a.str(10, k).str(6, v);
                        });
                    };
                    arg("threads", &threads);
                    arg("losses", &group.len().to_string());
                    if !details.is_empty() {
                        arg("detail", &details);
                    }
                });
            });
            self.packet(LOSS_SEQUENCE, |p| {
                p.uint(8, end);
                p.message(11, |e| {
                    e.uint(9, SLICE_END).uint(11, LOSS_TRACK_UUID);
                });
            });
            i = j;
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
        trace.message(1, |p| {
            p.uint(10, seq);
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
        {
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
                p.uint(13, SEQ_INCREMENTAL_STATE_CLEARED);
                p.message(60, |t| {
                    t.uint(1, thread_uuid);
                    if tid <= crate::decode::IDLE_BASE {
                        t.str(2, &name);
                    } else {
                        t.message(4, |th| {
                            th.int(1, pid as i64).int(2, tid as i64).str(5, &name);
                        });
                    }
                });
            });
            // The slices go on a child track named like the thread: the system
            // trace puts the thread's syscalls on the thread track itself, and
            // kernel slices interleaved with those would not nest.
            self.packet(seq, |p| {
                p.message(60, |t| {
                    t.uint(1, uuid).str(2, &name).uint(5, thread_uuid);
                });
                p.message(59, |defaults| {
                    defaults.message(11, |te| {
                        te.uint(11, uuid);
                    });
                });
                p.message(12, |interned| {
                    interned.message(1, |c| {
                        c.uint(1, USER_IID).str(2, USER_CATEGORY);
                    });
                    interned.message(1, |c| {
                        c.uint(1, KERNEL_IID).str(2, KERNEL_CATEGORY);
                    });
                });
            });
            self.threads.push(ThreadOut {
                seq,
                interned: vec![],
                open: vec![],
            });
        }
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
            p.uint(8, ts).uint(13, SEQ_NEEDS_INCREMENTAL_STATE);
            if let Some(name) = &name {
                p.message(12, |interned| {
                    interned.message(2, |n| {
                        n.uint(1, iid).str(2, name);
                    });
                });
            }
            p.message(11, |e| {
                e.uint(9, SLICE_BEGIN).uint(10, iid).uint(3, category);
            });
        });
    }

    fn write_end(&mut self, ti: usize, ts: u64) {
        let seq = self.threads[ti].seq;
        self.packet(seq, |p| {
            p.uint(8, ts).uint(13, SEQ_NEEDS_INCREMENTAL_STATE);
            p.message(11, |e| {
                e.uint(9, SLICE_END);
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

fn loss_detail(loss: Loss) -> Option<String> {
    match loss {
        Loss::Overflow => Some("PT buffer overflow in the cpu".into()),
        Loss::Truncated => Some("perf's AUX buffer was full".into()),
        Loss::Missing => Some("bytes missing between AUX chunks".into()),
        Loss::Decode(code) => Some(crate::ipt::errstr(code)),
    }
}

/// Data lost on one thread, from `begin` to `end`.
struct Lost {
    begin: u64,
    end: u64,
    tid: i32,
    loss: Loss,
}
