//! Cuts perf's AUX byte streams into independently decodable units, and says
//! which thread wrote each byte.
//!
//! perf writes one AUX stream per cpu (or per thread). A stream is a sequence
//! of contiguous segments; data was lost between segments. Each segment is
//! cut further at PSB packets, where a decoder can start from scratch, so
//! units decode in parallel and their outputs concatenate in stream order.

use crate::ipt;
use crate::perf::{self, PerfData};
use crate::stack::Loss;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

/// PSB packet: the decoder synchronization point.
const PSB: [u8; 16] = [
    0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82, 0x02, 0x82,
];

/// A contiguous piece of an AUX stream stored contiguously in perf.data.
#[derive(Debug, Clone)]
struct Piece {
    /// Position in the AUX stream.
    aux: u64,
    file: Range<usize>,
}

/// A range of one stream that decodes on its own.
#[derive(Debug)]
pub struct Unit {
    pub stream: usize,
    pub cpu: i32,
    /// Set when perf used per-thread buffers: the whole stream is this thread.
    pub fixed_tid: Option<i32>,
    /// Data lost right before this unit.
    pub loss_before: Option<Loss>,
    /// The PSB+ the next unit starts at, if it directly continues this one:
    /// decoding stops at its ip, and its time ends this unit's last run.
    pub stop: ipt::Psb,
    /// Data lost right after this unit.
    pub loss_after: Option<Loss>,
    pieces: Vec<Piece>,
    /// Perf time of (about) the unit's start; decoding goes in this order.
    pub time: u64,
}

impl Unit {
    pub fn len(&self) -> usize {
        self.pieces.iter().map(|p| p.file.len()).sum()
    }

    /// The unit's bytes; copied only if they span several pieces.
    pub fn data<'m>(&self, file: &'m [u8]) -> Cow<'m, [u8]> {
        match self.pieces.as_slice() {
            [p] => Cow::Borrowed(&file[p.file.clone()]),
            pieces => Cow::Owned(
                pieces
                    .iter()
                    .flat_map(|p| &file[p.file.clone()])
                    .copied()
                    .collect(),
            ),
        }
    }

    /// Position in the AUX stream of byte `pos` of `data()`.
    pub fn aux_offset(&self, mut pos: u64) -> u64 {
        for p in &self.pieces {
            if pos < p.file.len() as u64 {
                return p.aux + pos;
            }
            pos -= p.file.len() as u64;
        }
        self.pieces
            .last()
            .map_or(0, |p| p.aux + p.file.len() as u64)
    }
}

fn find_psb(bytes: &[u8], from: usize) -> Option<usize> {
    bytes
        .get(from..)?
        .windows(PSB.len())
        .position(|w| w == PSB)
        .map(|p| p + from)
}

/// Which thread wrote each byte range of a stream, from PERF_RECORD_AUX:
/// perf emits one when a traced thread is scheduled out, carrying its tid.
#[derive(Default)]
pub struct Owners {
    /// Stream key -> (aux start, aux end, tid, perf time), sorted by start.
    by_key: HashMap<i32, Vec<(u64, u64, i32, u64)>>,
}

impl Owners {
    pub fn new(perf: &PerfData) -> Owners {
        let per_cpu = per_cpu(perf);
        let mut by_key: HashMap<i32, Vec<(u64, u64, i32, u64)>> = HashMap::new();
        for r in &perf.records {
            if let perf::Event::Aux { offset, size, .. } = r.event {
                if size > 0 {
                    let key = if per_cpu { r.id.cpu as i32 } else { r.id.tid };
                    by_key.entry(key).or_default().push((
                        offset,
                        offset + size,
                        r.id.tid,
                        r.id.time,
                    ));
                }
            }
        }
        for v in by_key.values_mut() {
            v.sort_unstable();
        }
        Owners { by_key }
    }

    /// (tid, perf time when its range ended) for stream position `aux`.
    pub fn get(&self, key: i32, aux: u64) -> Option<(i32, u64)> {
        let v = self.by_key.get(&key)?;
        let &(_, end, tid, time) = v.get(v.partition_point(|r| r.0 <= aux).checked_sub(1)?)?;
        (aux < end).then_some((tid, time))
    }
}

fn per_cpu(perf: &PerfData) -> bool {
    perf.pt.map_or(true, |p| p.per_cpu_mmaps)
}

/// The stream key of a unit, for `Owners::get`.
pub fn key(u: &Unit) -> i32 {
    u.fixed_tid.unwrap_or(u.cpu)
}

/// Cuts every stream into units of about `unit_bytes`. Returns them grouped
/// by stream, in stream order.
pub fn units(perf: &PerfData, owners: &Owners, unit_bytes: usize) -> Vec<Vec<Unit>> {
    let per_cpu = per_cpu(perf);
    let mut by_key: BTreeMap<i32, Vec<&perf::AuxChunk>> = BTreeMap::new();
    for c in &perf.chunks {
        by_key
            .entry(if per_cpu { c.cpu } else { c.tid })
            .or_default()
            .push(c);
    }
    // perf stopped writing at the end of a truncated record; what follows was
    // written after tracing resumed.
    let mut truncations: HashMap<i32, Vec<u64>> = HashMap::new();
    for r in &perf.records {
        if let perf::Event::Aux {
            offset,
            size,
            flags,
        } = r.event
        {
            if flags & perf::AUX_FLAG_TRUNCATED != 0 {
                truncations
                    .entry(if per_cpu { r.id.cpu as i32 } else { r.id.tid })
                    .or_default()
                    .push(offset + size);
            }
        }
    }

    let mut out = vec![];
    for (stream, (key, mut chunks)) in by_key.into_iter().enumerate() {
        chunks.sort_by_key(|c| c.offset);
        let mut cuts = truncations.remove(&key).unwrap_or_default();
        cuts.sort_unstable();
        let mut segments: Vec<(Option<Loss>, Vec<Piece>)> = vec![];
        let mut next_aux = None;
        for c in chunks {
            let mut piece = Piece {
                aux: c.offset,
                file: c.data.clone(),
            };
            if next_aux != Some(piece.aux) {
                segments.push((next_aux.map(|_| Loss::Missing), vec![]));
            }
            next_aux = Some(piece.aux + piece.file.len() as u64);
            // Split at truncation points inside (or at the start of) this piece.
            let (first, end) = (
                cuts.partition_point(|&t| t < piece.aux),
                piece.aux + piece.file.len() as u64,
            );
            for &t in cuts[first..].iter().take_while(|&&t| t < end) {
                let head = (t - piece.aux) as usize;
                if head > 0 {
                    let rest = piece.file.start + head..piece.file.end;
                    segments.last_mut().unwrap().1.push(Piece {
                        aux: piece.aux,
                        file: piece.file.start..rest.start,
                    });
                    piece = Piece { aux: t, file: rest };
                }
                if !segments.last().unwrap().1.is_empty() {
                    segments.push((Some(Loss::Truncated), vec![]));
                }
            }
            segments.last_mut().unwrap().1.push(piece);
        }

        let cpu = if per_cpu { key } else { -1 };
        let fixed_tid = (!per_cpu).then_some(key);
        let mut units: Vec<Unit> = vec![];
        for (loss, pieces) in segments {
            if let (Some(loss), Some(prev)) = (loss, units.last_mut()) {
                prev.loss_after = Some(loss);
            }
            let mut unit = Unit {
                stream,
                cpu,
                fixed_tid,
                loss_before: loss,
                stop: Default::default(),
                loss_after: None,
                pieces: vec![],
                time: 0,
            };
            // A unit is cut only after a PSB of its own, so that every unit
            // but a segment's first starts where the previous one could decode.
            let (mut size, mut psb_at) = (0, None);
            for mut piece in pieces {
                loop {
                    let bytes = &perf.map[piece.file.clone()];
                    if psb_at.is_none() {
                        psb_at = find_psb(bytes, 0).map(|p| size + p);
                    }
                    let Some(own) = psb_at else { break };
                    // The first PSB at least `unit_bytes` in, past the unit's own.
                    let from = unit_bytes.max(own + PSB.len()).saturating_sub(size);
                    let Some(at) = (from < bytes.len())
                        .then(|| find_psb(bytes, from))
                        .flatten()
                    else {
                        break;
                    };
                    unit.pieces.push(Piece {
                        aux: piece.aux,
                        file: piece.file.start..piece.file.start + at,
                    });
                    unit.stop = ipt::psb(&bytes[at..]);
                    let next = Unit {
                        pieces: vec![],
                        loss_before: None,
                        stop: Default::default(),
                        ..unit
                    };
                    units.push(std::mem::replace(&mut unit, next));
                    piece = Piece {
                        aux: piece.aux + at as u64,
                        file: piece.file.start + at..piece.file.end,
                    };
                    (size, psb_at) = (0, Some(0));
                }
                size += piece.file.len();
                unit.pieces.push(piece);
            }
            if !unit.pieces.is_empty() {
                units.push(unit);
            }
        }
        // Order by the TSC of the unit's first PSB; failing that, by the
        // AUX record covering its start (absent system-wide, where perf
        // writes one only when the buffer wakes it).
        let mut start_tsc = None;
        for u in &mut units {
            let tsc = start_tsc.or_else(|| {
                let bytes = &perf.map[u.pieces[0].file.clone()];
                ipt::psb(&bytes[find_psb(bytes, 0)?..]).tsc
            });
            u.time = match (tsc, perf.time_conv) {
                (Some(tsc), Some(conv)) => conv.tsc_to_ns(tsc),
                _ => owners.get(key, u.aux_offset(0)).map_or(0, |(_, t)| t),
            };
            start_tsc = u.stop.tsc;
        }
        out.push(units);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perf::{AuxChunk, Event, Record, SampleId, AUX_FLAG_TRUNCATED};
    use crate::util::Mmap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Per-cpu perf data whose file holds `file`.
    fn perf_data(file: &[u8], chunks: Vec<AuxChunk>, records: Vec<Record>) -> PerfData {
        static N: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "pt-perfetto-units-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, file).unwrap();
        let map = Arc::new(Mmap::open(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        PerfData {
            path,
            map,
            attrs: vec![],
            records,
            chunks,
            time_conv: None,
            pt: None,
            cpu: None,
            build_ids: HashMap::new(),
        }
    }

    /// Bytes `file` of perf.data hold AUX stream bytes from `aux` on, for cpu 0.
    fn chunk(aux: u64, file: Range<usize>) -> AuxChunk {
        AuxChunk {
            cpu: 0,
            tid: 1,
            offset: aux,
            data: file,
        }
    }

    fn aux_record(cpu: u32, tid: i32, time: u64, aux: Range<u64>, flags: u64) -> Record {
        Record {
            id: SampleId { tid, time, cpu },
            event: Event::Aux {
                offset: aux.start,
                size: aux.end - aux.start,
                flags,
            },
        }
    }

    /// `len` padding bytes with a PSB at each of `psbs`.
    fn trace(len: usize, psbs: &[usize]) -> Vec<u8> {
        let mut t = vec![0; len];
        for &p in psbs {
            t[p..p + PSB.len()].copy_from_slice(&PSB);
        }
        t
    }

    fn lens(units: &[Unit]) -> Vec<usize> {
        units.iter().map(Unit::len).collect()
    }

    #[test]
    fn find_psb_finds_the_first_psb_at_or_after_from() {
        let t = trace(64, &[5, 30]);
        assert_eq!(find_psb(&t, 0), Some(5));
        assert_eq!(find_psb(&t, 5), Some(5));
        assert_eq!(find_psb(&t, 6), Some(30));
        assert_eq!(find_psb(&t, 31), None);
    }

    #[test]
    fn find_psb_ignores_a_partial_psb_and_a_start_past_the_end() {
        assert_eq!(find_psb(&PSB[..PSB.len() - 1], 0), None);
        assert_eq!(find_psb(&PSB, PSB.len() + 1), None);
    }

    #[test]
    fn owner_is_the_thread_whose_aux_record_covers_the_byte() {
        let perf = perf_data(
            &[],
            vec![],
            vec![
                aux_record(0, 7, 1000, 0..100, 0),
                aux_record(0, 8, 2000, 100..250, 0),
            ],
        );
        let owners = Owners::new(&perf);
        assert_eq!(owners.get(0, 0), Some((7, 1000)));
        assert_eq!(owners.get(0, 99), Some((7, 1000)));
        assert_eq!(owners.get(0, 100), Some((8, 2000)));
        assert_eq!(owners.get(0, 249), Some((8, 2000)));
    }

    #[test]
    fn bytes_outside_every_aux_record_have_no_owner() {
        let perf = perf_data(
            &[],
            vec![],
            vec![
                aux_record(0, 7, 1000, 100..200, 0),
                aux_record(0, 8, 2000, 300..400, 0),
            ],
        );
        let owners = Owners::new(&perf);
        assert_eq!(owners.get(0, 50), None, "before the first");
        assert_eq!(owners.get(0, 250), None, "in a gap");
        assert_eq!(owners.get(0, 400), None, "after the last");
        assert_eq!(owners.get(1, 150), None, "another cpu");
    }

    #[test]
    fn units_are_cut_at_the_first_psb_past_unit_bytes() {
        let t = trace(160, &[0, 40, 80, 120]);
        let perf = perf_data(&t, vec![chunk(0, 0..160)], vec![]);
        let units = units(&perf, &Owners::default(), 50).remove(0);
        assert_eq!(lens(&units), [80, 80]);
        assert_eq!(units[1].aux_offset(0), 80);
        assert!(units
            .iter()
            .all(|u| u.loss_before.is_none() && u.loss_after.is_none()));
    }

    #[test]
    fn a_unit_is_not_cut_before_a_psb_of_its_own() {
        let t = trace(50, &[10, 30]);
        let perf = perf_data(&t, vec![chunk(0, 0..50)], vec![]);
        let units = units(&perf, &Owners::default(), 1).remove(0);
        assert_eq!(lens(&units), [30, 20]);
    }

    #[test]
    fn contiguous_chunks_form_one_unit_in_stream_order() {
        // The stream's second half is stored first in the file.
        let mut file = trace(32, &[]);
        file.extend(trace(32, &[0]));
        let perf = perf_data(&file, vec![chunk(32, 0..32), chunk(0, 32..64)], vec![]);
        let units = units(&perf, &Owners::default(), 1 << 20).remove(0);
        assert_eq!(lens(&units), [64]);
        assert_eq!(*units[0].data(&perf.map), trace(64, &[0]));
        assert_eq!(units[0].aux_offset(40), 40);
    }

    #[test]
    fn a_gap_between_chunks_is_missing_data() {
        let t = trace(64, &[0, 32]);
        let perf = perf_data(&t, vec![chunk(0, 0..32), chunk(100, 32..64)], vec![]);
        let units = units(&perf, &Owners::default(), 1 << 20).remove(0);
        assert_eq!(lens(&units), [32, 32]);
        assert_eq!(units[0].loss_before, None);
        assert_eq!(units[0].loss_after, Some(Loss::Missing));
        assert_eq!(units[1].loss_before, Some(Loss::Missing));
        assert_eq!(units[1].aux_offset(0), 100);
    }

    #[test]
    fn a_truncated_aux_record_ends_a_segment_inside_a_chunk() {
        let t = trace(64, &[0, 32]);
        let truncated = aux_record(0, 7, 1000, 0..20, AUX_FLAG_TRUNCATED);
        let perf = perf_data(&t, vec![chunk(0, 0..64)], vec![truncated]);
        let units = units(&perf, &Owners::default(), 1 << 20).remove(0);
        assert_eq!(lens(&units), [20, 44]);
        assert_eq!(units[0].loss_after, Some(Loss::Truncated));
        assert_eq!(units[1].loss_before, Some(Loss::Truncated));
        assert_eq!(units[1].aux_offset(0), 20);
    }

    #[test]
    fn a_truncation_at_a_chunk_boundary_ends_a_segment() {
        let t = trace(64, &[0, 32]);
        let truncated = aux_record(0, 7, 1000, 0..32, AUX_FLAG_TRUNCATED);
        let perf = perf_data(
            &t,
            vec![chunk(0, 0..32), chunk(32, 32..64)],
            vec![truncated],
        );
        let units = units(&perf, &Owners::default(), 1 << 20).remove(0);
        assert_eq!(lens(&units), [32, 32]);
        assert_eq!(units[1].loss_before, Some(Loss::Truncated));
    }
}
