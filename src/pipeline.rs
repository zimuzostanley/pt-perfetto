//! Parallel decoding with in-order delivery.
//!
//! Worker threads decode units, earliest first. The caller consumes chunks
//! merged across streams by time, so it needs each stream's units in order;
//! at most `budget` units are decoded ahead of it, which bounds memory. The
//! unit the caller is waiting for is always decoded next, ahead of the
//! budget, so the pipeline cannot stall.

use crate::decode::{Chunk, Context, Output, Stats, Worker};
use crate::stack::LossMark;
use crate::timing;
use crate::units::Unit;
use std::collections::{HashMap, VecDeque};
use std::sync::{Condvar, Mutex};

struct State {
    /// Unit ids in decode order.
    order: Vec<usize>,
    /// Position in `order` of the first unit not yet started.
    next: usize,
    started: Vec<bool>,
    done: HashMap<usize, Output>,
    /// Units started but not yet taken by the consumer.
    outstanding: usize,
    /// The unit the consumer is blocked on.
    wanted: Option<usize>,
    /// A worker panicked; the consumer must not wait forever.
    failed: bool,
}

/// Marks the state failed if a worker unwinds.
struct PanicGuard<'a>(&'a Mutex<State>, &'a Condvar);

impl Drop for PanicGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).failed = true;
            self.1.notify_all();
        }
    }
}

/// Decodes `streams` (each a list of units in stream order) on `threads`
/// workers and calls `f` with every chunk, merged across streams by time.
/// Returns the stats and the units' loss marks.
pub fn decode(
    cx: &Context,
    streams: Vec<Vec<Unit>>,
    threads: usize,
    mut f: impl FnMut(Chunk),
) -> (Stats, timing::Stats, Vec<LossMark>) {
    let units: Vec<Unit> = streams.into_iter().flatten().collect();
    let mut by_stream: Vec<VecDeque<usize>> = vec![];
    for (id, u) in units.iter().enumerate() {
        if by_stream.len() <= u.stream {
            by_stream.resize(u.stream + 1, VecDeque::new());
        }
        by_stream[u.stream].push_back(id);
    }
    let mut order: Vec<usize> = (0..units.len()).collect();
    order.sort_by_key(|&id| (units[id].time, units[id].stream));
    let budget = 2 * threads;
    let state = Mutex::new(State {
        order,
        next: 0,
        started: vec![false; units.len()],
        done: HashMap::new(),
        outstanding: 0,
        wanted: None,
        failed: false,
    });
    let cv = Condvar::new();

    // Picks the next unit for a worker; None when all are started.
    let take = || -> Option<usize> {
        let mut s = state.lock().unwrap();
        loop {
            if let Some(id) = s.wanted.filter(|&id| !s.started[id]) {
                s.started[id] = true;
                s.outstanding += 1;
                return Some(id);
            }
            while s.next < s.order.len() && s.started[s.order[s.next]] {
                s.next += 1;
            }
            if s.next == s.order.len() {
                return None;
            }
            if s.outstanding < budget {
                let id = s.order[s.next];
                s.started[id] = true;
                s.outstanding += 1;
                return Some(id);
            }
            s = cv.wait(s).unwrap();
        }
    };

    let mut stats = Stats::default();
    let mut tstats = timing::Stats::default();
    let mut marks = vec![];
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (units, state, cv, take) = (&units, &state, &cv, &take);
            scope.spawn(move || {
                let _guard = PanicGuard(state, cv);
                let mut worker = Worker::new(cx);
                while let Some(id) = take() {
                    let out = worker.decode(&units[id]);
                    state.lock().unwrap().done.insert(id, out);
                    cv.notify_all();
                }
            });
        }

        // The consumer: per stream, the chunks of its current unit.
        let mut heads: Vec<VecDeque<Chunk>> = by_stream.iter().map(|_| VecDeque::new()).collect();
        let mut fill = |stream: usize, heads: &mut Vec<VecDeque<Chunk>>| {
            while heads[stream].is_empty() {
                let Some(id) = by_stream[stream].pop_front() else {
                    return;
                };
                let mut s = state.lock().unwrap();
                let out = loop {
                    if let Some(out) = s.done.remove(&id) {
                        break out;
                    }
                    assert!(!s.failed, "a decoder thread panicked");
                    s.wanted = Some(id);
                    cv.notify_all();
                    s = cv.wait(s).unwrap();
                };
                s.outstanding -= 1;
                s.wanted = None;
                drop(s);
                cv.notify_all();
                stats.add(&out.stats);
                tstats.add(&out.timing);
                marks.extend(out.marks);
                heads[stream] = out.chunks.into();
            }
        };
        for stream in 0..heads.len() {
            fill(stream, &mut heads);
        }
        loop {
            let next = (0..heads.len())
                .filter_map(|i| {
                    heads[i]
                        .front()
                        .map(|c| ((c.elements.first().map_or(0, |e| e.ts), c.cpu), i))
                })
                .min();
            let Some((_, i)) = next else { break };
            f(heads[i].pop_front().unwrap());
            fill(i, &mut heads);
        }
    });
    (stats, tstats, marks)
}
