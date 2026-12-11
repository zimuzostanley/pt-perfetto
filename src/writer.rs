//! Streaming Perfetto output: the system trace, then PT slices written as the
//! stack builders produce them. Memory use does not grow with trace length.

use crate::addrspace::{AddrSpace, FuncKey};
use crate::proto::Encoder;
use crate::stack::{Loss, Sink, Slice};
use crate::util::{Context, Result};
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};

const SEQ_INCREMENTAL_STATE_CLEARED: u64 = 1;
const SEQ_NEEDS_INCREMENTAL_STATE: u64 = 2;
const SLICE_BEGIN: u64 = 1;
const SLICE_END: u64 = 2;
const INSTANT: u64 = 3;
const CATEGORY_IID: u64 = 1;
pub const CATEGORY: &str = "pt";
/// Sequence ids: one for the loss track, then one per thread.
const LOSS_SEQUENCE: u64 = 0x5054_0000;
const THREAD_UUID_BASE: u64 = 0x5054_0000_0000_0000;
const LOSS_TRACK_UUID: u64 = 0x5054_FFFF_FFFF_FFFF;

/// A frame the writer has been told about but may not have written yet.
struct Open {
    func: FuncKey,
    ts: u64,
    written: bool,
}

struct ThreadOut {
    seq: u64,
    uuid: u64,
    /// Name iids already interned on this thread's sequence.
    interned: HashSet<u64>,
    open: Vec<Open>,
}

pub struct TraceWriter<'a> {
    out: PathBuf,
    tmp: PathBuf,
    w: Box<dyn Write + 'a>,
    space: &'a AddrSpace,
    min_dur: u64,
    /// Global name iids (the same function has the same iid on every sequence).
    names: HashMap<FuncKey, u64>,
    threads: HashMap<i32, ThreadOut>,
    /// First write error; reported by `finish`.
    error: Option<std::io::Error>,
    pub slices: u64,
    pub dropped_short: u64,
}

impl<'a> TraceWriter<'a> {
    /// Starts `out` (gzip if it ends in .gz) with the system trace, if any.
    /// Serialized `Trace` messages concatenate, so merging is appending.
    pub fn create(out: &Path, system: Option<&Path>, space: &'a AddrSpace, min_dur: u64) -> Result<Self> {
        let tmp = out.with_extension("tmp");
        let file = File::create(&tmp).context(|| format!("create {}", tmp.display()))?;
        let mut w: Box<dyn Write> = if out.extension().is_some_and(|e| e == "gz") {
            Box::new(GzEncoder::new(BufWriter::new(file), Compression::fast()))
        } else {
            Box::new(BufWriter::new(file))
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
            names: HashMap::new(),
            threads: HashMap::new(),
            error: None,
            slices: 0,
            dropped_short: 0,
        };
        tw.packet(LOSS_SEQUENCE, |p| {
            p.uint(13, SEQ_INCREMENTAL_STATE_CLEARED);
            p.message(60, |t| {
                t.uint(1, LOSS_TRACK_UUID).str(2, "Intel PT trace loss");
            });
        });
        Ok(tw)
    }

    /// Flushes and atomically moves the file into place.
    pub fn finish(mut self) -> Result<()> {
        if let Some(e) = self.error.take() {
            return Err(e).context(|| format!("write {}", self.tmp.display()));
        }
        self.w.flush()?;
        drop(self.w); // finishes the gzip stream
        std::fs::rename(&self.tmp, &self.out).context(|| format!("rename to {}", self.out.display()))?;
        Ok(())
    }

    /// Appends one TracePacket (field 1 of `Trace`) on sequence `seq`.
    fn packet(&mut self, seq: u64, f: impl FnOnce(&mut Encoder)) {
        let mut trace = Encoder::new();
        trace.message(1, |p| {
            p.uint(10, seq);
            f(p);
        });
        if self.error.is_none() {
            if let Err(e) = self.w.write_all(&trace.buf) {
                self.error = Some(e);
            }
        }
    }

    fn thread(&mut self, tid: i32) -> &mut ThreadOut {
        if !self.threads.contains_key(&tid) {
            let seq = LOSS_SEQUENCE + 1 + self.threads.len() as u64;
            let uuid = THREAD_UUID_BASE | tid as u32 as u64;
            let pid = self.space.pid_of(tid);
            let name = self.space.thread_names.get(&tid).cloned().unwrap_or_default();
            self.packet(seq, |p| {
                p.uint(13, SEQ_INCREMENTAL_STATE_CLEARED);
                p.message(60, |t| {
                    t.uint(1, uuid);
                    t.message(4, |th| {
                        th.int(1, pid as i64).int(2, tid as i64).str(5, &name);
                    });
                });
                p.message(12, |interned| {
                    interned.message(1, |c| {
                        c.uint(1, CATEGORY_IID).str(2, CATEGORY);
                    });
                });
            });
            self.threads.insert(tid, ThreadOut { seq, uuid, interned: HashSet::new(), open: vec![] });
        }
        self.threads.get_mut(&tid).unwrap()
    }

    fn write_begin(&mut self, tid: i32, func: FuncKey, ts: u64) {
        let next_iid = self.names.len() as u64 + 1;
        let iid = *self.names.entry(func).or_insert(next_iid);
        let t = self.thread(tid);
        let (seq, uuid, new_name) = (t.seq, t.uuid, t.interned.insert(iid));
        self.packet(seq, |p| {
            p.uint(8, ts).uint(13, SEQ_NEEDS_INCREMENTAL_STATE);
            if new_name {
                let name = self.space.func_name(func);
                p.message(12, |interned| {
                    interned.message(2, |n| {
                        n.uint(1, iid).str(2, &name);
                    });
                });
            }
            p.message(11, |e| {
                e.uint(9, SLICE_BEGIN).uint(11, uuid).uint(10, iid).uint(3, CATEGORY_IID);
            });
        });
    }

    fn write_end(&mut self, tid: i32, ts: u64) {
        let t = self.thread(tid);
        let (seq, uuid) = (t.seq, t.uuid);
        self.packet(seq, |p| {
            p.uint(8, ts).uint(13, SEQ_NEEDS_INCREMENTAL_STATE);
            p.message(11, |e| {
                e.uint(9, SLICE_END).uint(11, uuid);
            });
        });
    }
}

impl Sink for TraceWriter<'_> {
    fn begin(&mut self, tid: i32, func: FuncKey, ts: u64) {
        let written = self.min_dur == 0;
        if written {
            self.write_begin(tid, func, ts);
        }
        self.thread(tid).open.push(Open { func, ts, written });
    }

    /// Short slices are dropped; a slice is written once it is known to be
    /// long enough, after any of its ancestors that were not yet written.
    fn slice(&mut self, s: &Slice) {
        let Some(top) = self.thread(s.tid).open.pop() else { return };
        if !top.written {
            if s.end - top.ts < self.min_dur {
                self.dropped_short += 1;
                return;
            }
            let unwritten: Vec<(usize, FuncKey, u64)> = self.threads[&s.tid]
                .open
                .iter()
                .enumerate()
                .filter(|(_, o)| !o.written)
                .map(|(i, o)| (i, o.func, o.ts))
                .collect();
            for (i, func, ts) in unwritten {
                self.write_begin(s.tid, func, ts);
                self.threads.get_mut(&s.tid).unwrap().open[i].written = true;
            }
            self.write_begin(s.tid, top.func, top.ts);
        }
        self.write_end(s.tid, s.end);
        self.slices += 1;
    }

    fn loss(&mut self, tid: i32, ts: u64, loss: Loss) {
        self.packet(LOSS_SEQUENCE, |p| {
            p.uint(8, ts);
            p.message(11, |e| {
                e.uint(9, INSTANT).uint(11, LOSS_TRACK_UUID).str(23, &format!("{} (tid {tid})", loss_name(loss)));
            });
        });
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

pub fn loss_name(loss: Loss) -> String {
    match loss {
        Loss::Overflow => "PT overflow".into(),
        Loss::Truncated => "AUX buffer full".into(),
        Loss::Missing => "AUX data missing".into(),
        Loss::Decode(code) => format!("decode error: {}", crate::ipt::errstr(code)),
    }
}
