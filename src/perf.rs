//! perf.data reader: attributes, sideband records and AUX trace chunks.
//!
//! Only the records the decoder needs are parsed. Layouts follow
//! include/uapi/linux/perf_event.h and tools/perf/util/event.h.

use crate::bail;
use crate::util::{Context, Cursor, Mmap, Result};
use std::collections::HashMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const SAMPLE_TID: u64 = 1 << 1;
const SAMPLE_TIME: u64 = 1 << 2;
const SAMPLE_ID: u64 = 1 << 6;
const SAMPLE_CPU: u64 = 1 << 7;
const SAMPLE_STREAM_ID: u64 = 1 << 9;
const SAMPLE_IDENTIFIER: u64 = 1 << 16;

const MISC_CPUMODE_MASK: u16 = 7;
const MISC_KERNEL: u16 = 1;
const MISC_SWITCH_OUT: u16 = 1 << 13;
const MISC_COMM_EXEC: u16 = 1 << 13;
const MISC_MMAP_BUILD_ID: u16 = 1 << 14;
/// A BUILD_ID header entry carries its build-id length (else it is 20 bytes).
const MISC_BUILD_ID_SIZE: u16 = 1 << 15;

pub const AUX_FLAG_TRUNCATED: u64 = 0x01;

const FEAT_BUILD_ID: usize = 2;
const FEAT_CPUID: usize = 9;

#[derive(Debug, Clone)]
pub struct Attr {
    pub kind: u32,
    pub config: u64,
    pub sample_type: u64,
    pub ids: Vec<u64>,
}

/// Fields appended to every non-sample record when `sample_id_all` is set.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SampleId {
    pub tid: i32,
    pub time: u64,
    pub cpu: u32,
}

#[derive(Debug, Clone)]
pub enum Event {
    Mmap {
        pid: i32,
        start: u64,
        len: u64,
        pgoff: u64,
        path: String,
        exec: bool,
        kernel: bool,
        build_id: Vec<u8>,
        /// Inode of the file, where perf gave it instead of the build-id.
        inode: Option<u64>,
    },
    Comm {
        pid: i32,
        tid: i32,
        name: String,
        exec: bool,
    },
    Fork {
        pid: i32,
        ppid: i32,
        tid: i32,
    },
    /// Context switch. `out` = the sample tid is leaving the cpu.
    /// `other_tid` is the next/previous task for cpu-wide records, else -1.
    Switch {
        out: bool,
        other_tid: i32,
    },
    ItraceStart {
        pid: i32,
        tid: i32,
    },
    Aux {
        offset: u64,
        size: u64,
        flags: u64,
    },
    Lost {
        count: u64,
    },
}

#[derive(Debug, Clone)]
pub struct Record {
    pub id: SampleId,
    pub event: Event,
}

/// One PERF_RECORD_AUXTRACE payload.
#[derive(Debug, Clone)]
pub struct AuxChunk {
    pub cpu: i32,
    pub tid: i32,
    /// Position of this chunk in the AUX buffer's byte stream.
    pub offset: u64,
    /// Location of the payload in the file.
    pub data: Range<usize>,
}

/// PERF_RECORD_TIME_CONV: TSC -> perf clock (ns).
#[derive(Debug, Clone, Copy, Default)]
pub struct TimeConv {
    pub shift: u64,
    pub mult: u64,
    pub zero: u64,
}

impl TimeConv {
    pub fn tsc_to_ns(&self, tsc: u64) -> u64 {
        let quot = tsc >> self.shift;
        let rem = tsc & ((1u64 << self.shift) - 1);
        self.zero
            .wrapping_add(quot.wrapping_mul(self.mult))
            .wrapping_add(((rem as u128 * self.mult as u128) >> self.shift) as u64)
    }

    /// The inverse of `tsc_to_ns`.
    pub fn ns_to_tsc(&self, ns: u64) -> u64 {
        ((ns.wrapping_sub(self.zero) as u128) << self.shift)
            .checked_div(self.mult as u128)
            .unwrap_or(0) as u64
    }
}

/// Values from the intel_pt AUXTRACE_INFO private area that libipt needs.
#[derive(Debug, Clone, Copy, Default)]
pub struct PtInfo {
    /// perf_event_attr.type of the intel_pt PMU on the recording machine.
    pub pmu_type: u32,
    /// Bit mask of `mtc_period` in the intel_pt attr.config.
    pub mtc_freq_mask: u64,
    /// Bit of `cyc` in the intel_pt attr.config.
    pub cyc_bit: u64,
    pub tsc_ctc_ratio_n: u32,
    pub tsc_ctc_ratio_d: u32,
    pub max_nonturbo_ratio: u8,
    pub per_cpu_mmaps: bool,
}

pub struct PerfData {
    pub path: PathBuf,
    pub map: Arc<Mmap>,
    pub attrs: Vec<Attr>,
    pub records: Vec<Record>,
    pub chunks: Vec<AuxChunk>,
    pub time_conv: Option<TimeConv>,
    pub pt: Option<PtInfo>,
    /// (family, model, stepping) from the CPUID header feature.
    pub cpu: Option<(u16, u8, u8)>,
    /// path -> build-id from the BUILD_ID header feature.
    pub build_ids: HashMap<String, Vec<u8>>,
}

impl PerfData {
    /// Opens a perf.data file, or the `data` file inside a perf output directory.
    pub fn open(path: &Path) -> Result<PerfData> {
        let path = if path.is_dir() {
            path.join("data")
        } else {
            path.to_path_buf()
        };
        let map = Arc::new(Mmap::open(&path)?);
        let mut pd = PerfData {
            path,
            map,
            attrs: vec![],
            records: vec![],
            chunks: vec![],
            time_conv: None,
            pt: None,
            cpu: None,
            build_ids: HashMap::new(),
        };
        pd.parse()
            .context(|| format!("parse {}", pd.path.display()))?;
        Ok(pd)
    }

    fn parse(&mut self) -> Result<()> {
        let map = Arc::clone(&self.map);
        let data: &[u8] = &map;
        let mut h = Cursor::new(data);
        if h.bytes(8) != b"PERFILE2" {
            bail!("not a perf.data file (pipe mode and big-endian files are unsupported)");
        }
        let _header_size = h.u64();
        let attr_size = h.u64() as usize;
        let attrs_sec = (h.u64() as usize, h.u64() as usize);
        let data_sec = (h.u64() as usize, h.u64() as usize);
        let _event_types = (h.u64(), h.u64());
        let features = [h.u64(), h.u64(), h.u64(), h.u64()];
        if !h.ok() {
            bail!("truncated header");
        }

        self.attrs = parse_attrs(data, attrs_sec, attr_size)?;
        self.parse_features(data, data_sec, &features);
        let layout = IdLayout::new(&self.attrs);
        let end = (data_sec.0 + data_sec.1).min(data.len());
        let mut pos = data_sec.0;
        while pos + 8 <= end {
            let mut c = Cursor::new(&data[pos..end]);
            let (kind, misc, size) = (c.u32(), c.u16(), c.u16() as usize);
            if size < 8 || pos + size > end {
                bail!("corrupt record at file offset {pos:#x}");
            }
            let body = &data[pos + 8..pos + size];
            let mut next = pos + size;
            match kind {
                71 => {
                    // AUXTRACE: payload follows the record and is not counted in `size`.
                    let mut c = Cursor::new(body);
                    let (len, offset, _reference) = (c.u64() as usize, c.u64(), c.u64());
                    let (_idx, tid, cpu) = (c.u32(), c.u32() as i32, c.u32() as i32);
                    let data = next..(next + len).min(end);
                    next += len;
                    self.chunks.push(AuxChunk {
                        cpu,
                        tid,
                        offset,
                        data,
                    });
                }
                70 => self.pt = Some(parse_pt_info(body)),
                79 => {
                    let mut c = Cursor::new(body);
                    self.time_conv = Some(TimeConv {
                        shift: c.u64(),
                        mult: c.u64(),
                        zero: c.u64(),
                    });
                }
                _ => {
                    if let Some(event) = parse_event(kind, misc, body) {
                        let id = layout.sample_id(body);
                        self.records.push(Record { id, event });
                    }
                }
            }
            pos = next;
        }
        Ok(())
    }

    fn parse_features(&mut self, data: &[u8], data_sec: (usize, usize), bits: &[u64; 4]) {
        let mut table = Cursor::new(data.get(data_sec.0 + data_sec.1..).unwrap_or(&[]));
        for bit in 1..256 {
            if bits[bit / 64] & (1 << (bit % 64)) == 0 {
                continue;
            }
            let (off, size) = (table.u64() as usize, table.u64() as usize);
            let Some(sec) = data.get(off..off + size) else {
                continue;
            };
            match bit {
                FEAT_BUILD_ID => self.build_ids = parse_build_ids(sec),
                FEAT_CPUID => self.cpu = parse_cpuid(sec),
                _ => {}
            }
        }
    }
}

fn parse_attrs(data: &[u8], sec: (usize, usize), attr_size: usize) -> Result<Vec<Attr>> {
    if attr_size < 16 + 64 {
        bail!("bad attr size {attr_size}");
    }
    let mut attrs = vec![];
    let table = data.get(sec.0..sec.0 + sec.1).unwrap_or(&[]);
    for entry in table.chunks_exact(attr_size) {
        let mut c = Cursor::new(entry);
        let kind = c.u32();
        let _size = c.u32();
        let config = c.u64();
        let _period = c.u64();
        let sample_type = c.u64();
        let _read_format = c.u64();
        let _flags = c.u64();
        let mut ids_sec = Cursor::new(&entry[attr_size - 16..]);
        let (off, size) = (ids_sec.u64() as usize, ids_sec.u64() as usize);
        let ids = data
            .get(off..off + size)
            .unwrap_or(&[])
            .chunks_exact(8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
            .collect();
        attrs.push(Attr {
            kind,
            config,
            sample_type,
            ids,
        });
    }
    Ok(attrs)
}

/// Knows how to find the sample_id trailer of a record.
struct IdLayout {
    /// Used when all attrs agree, or as the fallback.
    default_type: u64,
    by_id: HashMap<u64, u64>,
    use_identifier: bool,
}

impl IdLayout {
    fn new(attrs: &[Attr]) -> Self {
        let default_type = attrs.first().map_or(0, |a| a.sample_type);
        let by_id = attrs
            .iter()
            .flat_map(|a| a.ids.iter().map(move |&id| (id, a.sample_type)))
            .collect();
        let use_identifier = attrs.iter().all(|a| a.sample_type & SAMPLE_IDENTIFIER != 0);
        IdLayout {
            default_type,
            by_id,
            use_identifier,
        }
    }

    /// Parses the trailer from the end of `body` (fields are in a fixed order).
    fn sample_id(&self, body: &[u8]) -> SampleId {
        if body.len() < 8 {
            return SampleId::default();
        }
        let mut st = self.default_type;
        if self.use_identifier {
            let id = u64::from_le_bytes(body[body.len() - 8..].try_into().unwrap());
            st = self.by_id.get(&id).copied().unwrap_or(st);
        }
        let mut end = body.len();
        let mut take = |n: usize| -> &[u8] {
            end = end.saturating_sub(n);
            &body[end..end + n.min(body.len() - end)]
        };
        let mut id = SampleId {
            tid: -1,
            ..Default::default()
        };
        if st & SAMPLE_IDENTIFIER != 0 {
            take(8);
        }
        if st & SAMPLE_CPU != 0 {
            id.cpu = Cursor::new(take(8)).u32();
        }
        if st & SAMPLE_STREAM_ID != 0 {
            take(8);
        }
        if st & SAMPLE_ID != 0 {
            take(8);
        }
        if st & SAMPLE_TIME != 0 {
            id.time = Cursor::new(take(8)).u64();
        }
        if st & SAMPLE_TID != 0 {
            let mut c = Cursor::new(take(8));
            c.u32(); // pid
            id.tid = c.u32() as i32;
        }
        id
    }
}

fn parse_event(kind: u32, misc: u16, body: &[u8]) -> Option<Event> {
    let mut c = Cursor::new(body);
    let kernel = misc & MISC_CPUMODE_MASK == MISC_KERNEL;
    let event = match kind {
        1 => {
            let (pid, _tid) = (c.u32() as i32, c.u32());
            let (start, len, pgoff) = (c.u64(), c.u64(), c.u64());
            Event::Mmap {
                pid,
                start,
                len,
                pgoff,
                path: c.cstr(),
                exec: true,
                kernel,
                build_id: vec![],
                inode: None,
            }
        }
        10 => {
            let (pid, _tid) = (c.u32() as i32, c.u32());
            let (start, len, pgoff) = (c.u64(), c.u64(), c.u64());
            let (mut build_id, mut inode) = (vec![], None);
            if misc & MISC_MMAP_BUILD_ID != 0 {
                let n = c.u8() as usize;
                c.bytes(3);
                build_id = c.bytes(20).get(..n).unwrap_or_default().to_vec();
            } else {
                c.bytes(8); // maj, min
                inode = Some(c.u64());
                c.u64(); // ino_generation
            }
            let prot = c.u32();
            let _flags = c.u32();
            let exec = prot & libc::PROT_EXEC as u32 != 0;
            Event::Mmap {
                pid,
                start,
                len,
                pgoff,
                path: c.cstr(),
                exec,
                kernel,
                build_id,
                inode,
            }
        }
        3 => {
            let (pid, tid) = (c.u32() as i32, c.u32() as i32);
            Event::Comm {
                pid,
                tid,
                name: c.cstr(),
                exec: misc & MISC_COMM_EXEC != 0,
            }
        }
        7 => {
            let (pid, ppid, tid) = (c.u32() as i32, c.u32() as i32, c.u32() as i32);
            Event::Fork { pid, ppid, tid }
        }
        2 => {
            c.u64();
            Event::Lost { count: c.u64() }
        }
        11 => Event::Aux {
            offset: c.u64(),
            size: c.u64(),
            flags: c.u64(),
        },
        12 => Event::ItraceStart {
            pid: c.u32() as i32,
            tid: c.u32() as i32,
        },
        14 => Event::Switch {
            out: misc & MISC_SWITCH_OUT != 0,
            other_tid: -1,
        },
        15 => {
            let _other_pid = c.u32();
            Event::Switch {
                out: misc & MISC_SWITCH_OUT != 0,
                other_tid: c.u32() as i32,
            }
        }
        _ => return None,
    };
    c.ok().then_some(event)
}

fn parse_pt_info(body: &[u8]) -> PtInfo {
    // Layout: u32 type, u32 reserved, then u64 priv[] indexed by INTEL_PT_* enum.
    let mut c = Cursor::new(body);
    c.u64();
    let p: Vec<u64> = (0..17).map(|_| c.u64()).collect();
    // INTEL_PT_PMU_TYPE=0 TIME_SHIFT=1 TIME_MULT=2 TIME_ZERO=3 CAP_USER_TIME_ZERO=4
    // TSC_BIT=5 NORETCOMP_BIT=6 HAVE_SCHED_SWITCH=7 SNAPSHOT_MODE=8 PER_CPU_MMAPS=9
    // MTC_BIT=10 MTC_FREQ_BITS=11 TSC_CTC_N=12 TSC_CTC_D=13 CYC_BIT=14
    // MAX_NONTURBO_RATIO=15 FILTER_STR_LEN=16
    PtInfo {
        pmu_type: p[0] as u32,
        mtc_freq_mask: p[11],
        cyc_bit: p[14],
        tsc_ctc_ratio_n: p[12] as u32,
        tsc_ctc_ratio_d: p[13] as u32,
        max_nonturbo_ratio: p[15] as u8,
        per_cpu_mmaps: p[9] != 0,
    }
}

impl PerfData {
    /// The intel_pt `mtc_period` the trace was recorded with, from the PT
    /// event's config (both as AUXTRACE_INFO describes them).
    pub fn mtc_freq(&self) -> Option<u8> {
        let pt = self.pt?;
        let attr = self.attrs.iter().find(|a| a.kind == pt.pmu_type)?;
        let mask = pt.mtc_freq_mask;
        Some(((attr.config & mask) >> mask.trailing_zeros().min(63)) as u8)
    }

    /// Whether the trace has CYC packets (cycle-accurate mode).
    pub fn cyc(&self) -> bool {
        let Some(pt) = self.pt else { return false };
        self.attrs
            .iter()
            .find(|a| a.kind == pt.pmu_type)
            .is_some_and(|a| a.config & pt.cyc_bit != 0)
    }
}

fn parse_build_ids(sec: &[u8]) -> HashMap<String, Vec<u8>> {
    let mut out = HashMap::new();
    let mut pos = 0;
    while pos + 8 <= sec.len() {
        let mut c = Cursor::new(&sec[pos..]);
        let (_kind, misc, size) = (c.u32(), c.u16(), c.u16() as usize);
        if size < 8 || pos + size > sec.len() {
            break;
        }
        let mut c = Cursor::new(&sec[pos + 8..pos + size]);
        c.u32(); // pid
        let raw = c.bytes(24);
        if raw.len() < 24 {
            break;
        }
        let len = if misc & MISC_BUILD_ID_SIZE != 0 {
            raw[20] as usize
        } else {
            20
        };
        out.insert(c.cstr(), raw[..len.min(20)].to_vec());
        pos += size;
    }
    out
}

fn parse_cpuid(sec: &[u8]) -> Option<(u16, u8, u8)> {
    // perf header string: u32 len, then "GenuineIntel,6,142,10".
    let mut c = Cursor::new(sec);
    let len = c.u32() as usize;
    let s = String::from_utf8_lossy(c.bytes(len));
    let mut parts = s
        .trim_end_matches('\0')
        .split(',')
        .skip(1)
        .map(|p| p.trim().parse::<u32>().ok());
    Some((
        parts.next()?? as u16,
        parts.next()?? as u8,
        parts.next()?? as u8,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_id_trailer() {
        let attrs = vec![Attr {
            kind: 0,
            config: 0,
            sample_type: SAMPLE_TID | SAMPLE_TIME | SAMPLE_CPU,
            ids: vec![],
        }];
        let layout = IdLayout::new(&attrs);
        let mut body = vec![0xaa; 4];
        body.extend(7u32.to_le_bytes());
        body.extend(8u32.to_le_bytes());
        body.extend(99u64.to_le_bytes());
        body.extend(3u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        let id = layout.sample_id(&body);
        assert_eq!(
            id,
            SampleId {
                tid: 8,
                time: 99,
                cpu: 3
            }
        );
    }
}
