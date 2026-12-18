//! Turns the decoder's raw TSC readings into boottime nanoseconds.

use crate::bail;
use crate::stack::{Element, Item};
use crate::util::{Context, Result};
use std::path::Path;

/// Linear TSC -> CLOCK_BOOTTIME mapping fitted from sampled pairs.
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    tsc0: u64,
    ns0: u64,
    ns_per_tick: f64,
}

impl Clock {
    /// Reads `clock.txt`: one "tsc boottime_ns" pair per line.
    pub fn load(path: &Path) -> Result<Clock> {
        let text = std::fs::read_to_string(path).context(|| format!("read {}", path.display()))?;
        let pairs: Vec<(u64, u64)> = text
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace().map(|v| v.parse::<u64>());
                Some((it.next()?.ok()?, it.next()?.ok()?))
            })
            .collect();
        match Clock::fit(&pairs) {
            Some(c) => Ok(c),
            None => bail!(
                "{}: need clock samples from before and after recording",
                path.display()
            ),
        }
    }

    /// Least-squares fit of ns against tsc.
    pub fn fit(pairs: &[(u64, u64)]) -> Option<Clock> {
        let &(tsc0, ns0) = pairs.first()?;
        let pts: Vec<(f64, f64)> = pairs
            .iter()
            .map(|&(t, n)| {
                (
                    t.wrapping_sub(tsc0) as i64 as f64,
                    n.wrapping_sub(ns0) as i64 as f64,
                )
            })
            .collect();
        let n = pts.len() as f64;
        let (mx, my) = (
            pts.iter().map(|p| p.0).sum::<f64>() / n,
            pts.iter().map(|p| p.1).sum::<f64>() / n,
        );
        let sxx: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
        // Samples spread by less than ~1000 TSC ticks (they are taken before
        // and after recording, seconds apart) give no usable slope.
        if sxx < 1e6 {
            return None;
        }
        let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
        let slope = sxy / sxx;
        // Re-anchor at the mean so the intercept is exact.
        let tsc_mean = tsc0.wrapping_add(mx.round() as u64);
        let ns_mean = ns0.wrapping_add(my.round() as u64);
        Some(Clock {
            tsc0: tsc_mean,
            ns0: ns_mean,
            ns_per_tick: slope,
        })
    }

    pub fn ns(&self, tsc: u64) -> u64 {
        let dt = tsc.wrapping_sub(self.tsc0) as i64 as f64;
        (self.ns0 as i64 + (dt * self.ns_per_tick).round() as i64) as u64
    }
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    /// Elements whose raw time was stale after a restart.
    pub stale: u64,
    /// Groups with no later timestamp to interpolate towards.
    pub unanchored: u64,
    /// `finish` calls (runs, or the tail of a unit) with no timing packet.
    pub untimed: u64,
    pub clamped: u64,
    pub max_clamp_ns: u64,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.stale += o.stale;
        self.unanchored += o.unanchored;
        self.untimed += o.untimed;
        self.clamped += o.clamped;
        self.max_clamp_ns = self.max_clamp_ns.max(o.max_clamp_ns);
    }
}

/// Times one unit's runs incrementally, so they are timed in bounded memory. Elements are `observe`d as they are produced; a prefix
/// whose interpolation anchor is known is then `finish`ed (raw TSC -> ns).
/// The order of elements is never changed.
pub struct Timer {
    clock: Clock,
    /// Last known raw time, and the stale value to ignore after a restart.
    last_raw: u64,
    stale_value: Option<u64>,
    /// Raw and converted time of the last finished element.
    finished_raw: u64,
    prev_ns: u64,
    /// Where untimed elements go when nothing before them was timed.
    start_ns: u64,
    pub stats: Stats,
}

impl Timer {
    pub fn new(clock: Clock) -> Timer {
        Timer {
            clock,
            last_raw: 0,
            stale_value: None,
            finished_raw: 0,
            prev_ns: 0,
            start_ns: 0,
            stats: Stats::default(),
        }
    }

    /// Untimed elements with nothing timed before them go at `ns` (about
    /// where their data starts) rather than at 0.
    pub fn starting_at(mut self, ns: u64) -> Timer {
        self.start_ns = ns;
        self
    }

    /// After a restart the decoder still reports the time from before the gap
    /// until the next timing packet; such readings are discarded (set to 0).
    pub fn observe(&mut self, e: &mut Element) {
        match e.item {
            Item::Resume => self.stale_value = Some(self.last_raw),
            Item::Code(_) if e.ts != 0 && self.stale_value == Some(e.ts) => {
                e.ts = 0;
                self.stats.stale += 1;
            }
            _ if e.ts != 0 => {
                self.stale_value = None;
                self.last_raw = e.ts;
            }
            _ => {}
        }
    }

    /// Converts observed elements to boottime ns. `next_raw` is the raw time
    /// of the element that follows (the anchor for the last group), if any.
    /// Returns false if nothing in them is timed: all get the previous time
    /// (or the start time, before any).
    pub fn finish(&mut self, elems: &mut [Element], next_raw: Option<u64>) -> bool {
        if !fill_unknown(elems, next_raw.unwrap_or(0), self.finished_raw) {
            self.stats.untimed += 1;
            let ns = if self.prev_ns != 0 {
                self.prev_ns
            } else {
                self.start_ns
            };
            elems.iter_mut().for_each(|e| e.ts = ns);
            return false;
        }
        self.finished_raw = elems.last().map_or(self.finished_raw, |e| e.ts);
        interpolate(elems, next_raw, &mut self.stats);
        for e in elems.iter_mut() {
            let ns = self.clock.ns(e.ts);
            if ns < self.prev_ns {
                self.stats.clamped += 1;
                self.stats.max_clamp_ns = self.stats.max_clamp_ns.max(self.prev_ns - ns);
            }
            self.prev_ns = self.prev_ns.max(ns);
            e.ts = self.prev_ns;
        }
        true
    }
}

/// Unknown (0) times take the next known time, else the previous one.
/// Returns false if nothing is known.
fn fill_unknown(elems: &mut [Element], next: u64, prev: u64) -> bool {
    let mut next = next;
    for e in elems.iter_mut().rev() {
        if e.ts == 0 {
            e.ts = next;
        } else {
            next = e.ts;
        }
    }
    let mut prev = prev;
    for e in elems.iter_mut() {
        if e.ts == 0 {
            e.ts = prev;
        } else {
            prev = e.ts;
        }
    }
    elems.iter().all(|e| e.ts != 0)
}

/// Spreads elements that share one raw time linearly by instruction count up
/// to the next later time. Restarts and losses end a span: time across a gap
/// is not interpolated.
fn interpolate(elems: &mut [Element], next_raw: Option<u64>, stats: &mut Stats) {
    let mut i = 0;
    while i < elems.len() {
        let raw = elems[i].ts;
        let mut j = i;
        while j < elems.len() && elems[j].ts == raw && matches!(elems[j].item, Item::Code(_)) {
            j += 1;
        }
        if j == i {
            i += 1;
            continue;
        }
        let anchor = match elems.get(j) {
            Some(e) => {
                (matches!(e.item, Item::Code(_) | Item::Pause) && e.ts > raw).then_some(e.ts)
            }
            None => next_raw.filter(|&t| t > raw),
        };
        match anchor {
            Some(anchor) => {
                let span = (anchor - raw) as f64;
                let insns = |e: &Element| match e.item {
                    Item::Code(c) => c.ninsn as f64,
                    _ => 0.0,
                };
                let total: f64 = elems[i..j].iter().map(insns).sum::<f64>().max(1.0);
                let mut done = 0.0;
                for e in &mut elems[i..j] {
                    e.ts = raw + (span * done / total) as u64;
                    done += insns(e);
                }
            }
            None => stats.unanchored += 1,
        }
        i = j;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::addrspace::FuncKey;
    use crate::stack::{Code, End};

    fn code(ts: u64, ninsn: u32) -> Element {
        let key = FuncKey { bin: 0, addr: 0 };
        Element {
            ts,
            item: Item::Code(Code {
                func: None,
                entry: key,
                ip: 0,
                ninsn,
                end: End::Next,
                kernel: false,
            }),
        }
    }
    fn at(ts: u64, item: Item) -> Element {
        Element { ts, item }
    }
    fn identity() -> Clock {
        Clock {
            tsc0: 0,
            ns0: 0,
            ns_per_tick: 1.0,
        }
    }
    /// Times a whole buffer in one go.
    fn assign(elems: &mut [Element], clock: &Clock, stats: &mut Stats) {
        let mut t = Timer::new(*clock);
        for e in elems.iter_mut() {
            t.observe(e);
        }
        t.finish(elems, None);
        *stats = t.stats.clone();
    }

    fn times(e: &[Element]) -> Vec<u64> {
        e.iter().map(|e| e.ts).collect()
    }

    #[test]
    fn interpolates_by_instruction_count() {
        let mut e = vec![code(100, 1), code(100, 3), code(100, 4), code(200, 1)];
        let mut s = Stats::default();
        assign(&mut e, &identity(), &mut s);
        assert_eq!(times(&e), vec![100, 112, 150, 200]);
        assert_eq!(s.unanchored, 1, "last group has no later anchor");
    }

    #[test]
    fn stale_time_after_restart_takes_first_fresh_time() {
        let mut e = vec![
            code(100, 1),
            at(0, Item::Pause),
            at(0, Item::Resume),
            code(100, 1),
            code(100, 1),
            code(500, 1),
        ];
        let mut s = Stats::default();
        assign(&mut e, &identity(), &mut s);
        assert_eq!(s.stale, 2);
        assert_eq!(times(&e)[3..], [500, 500, 500]);
    }

    #[test]
    fn does_not_interpolate_across_a_restart() {
        let mut e = vec![
            code(100, 1),
            code(100, 1),
            at(150, Item::Resume),
            code(300, 1),
        ];
        let mut s = Stats::default();
        assign(&mut e, &identity(), &mut s);
        assert_eq!(times(&e), vec![100, 100, 150, 300]);
    }

    #[test]
    fn clamps_and_counts_backward_time() {
        let mut e = vec![code(100, 1), code(90, 1), code(120, 1)];
        let mut s = Stats::default();
        assign(&mut e, &identity(), &mut s);
        assert_eq!(times(&e), vec![100, 100, 120]);
        assert_eq!((s.clamped, s.max_clamp_ns), (1, 10));
    }

    #[test]
    fn untimed_run_is_reported() {
        let mut e = vec![code(0, 1), code(0, 1)];
        let mut s = Stats::default();
        assign(&mut e, &identity(), &mut s);
        assert_eq!(s.untimed, 1);
    }

    #[test]
    fn untimed_run_with_nothing_timed_before_goes_at_the_start() {
        let mut t = Timer::new(identity()).starting_at(500);
        let mut untimed = vec![code(0, 1), code(0, 1)];
        assert!(!t.finish(&mut untimed, None));
        assert_eq!(times(&untimed), [500, 500]);
        // After a timed run, unknown times take its last time.
        let mut timed = vec![code(700, 1)];
        assert!(t.finish(&mut timed, None));
        let mut unknown = vec![code(0, 1)];
        assert!(t.finish(&mut unknown, None));
        assert_eq!(times(&unknown), [700]);
    }

    #[test]
    fn clock_fit() {
        // 2.5 ticks per ns, offset 1000 ns.
        let pairs: Vec<(u64, u64)> = (0..10)
            .map(|i| (5_000_000_000 + i * 250_000_000, 1000 + i * 100_000_000))
            .collect();
        let c = Clock::fit(&pairs).unwrap();
        assert_eq!(c.ns(5_000_000_000), 1000);
        assert_eq!(c.ns(5_000_000_000 + 2_500_000_000), 1_000_001_000);
        assert!(Clock::fit(&pairs[..1]).is_none());
    }

    #[test]
    fn finishing_in_pieces_matches_finishing_at_once() {
        let mut at_once = vec![code(100, 1), code(100, 1), code(200, 1), code(300, 1)];
        let mut s = Stats::default();
        assign(&mut at_once, &identity(), &mut s);

        let mut t = Timer::new(identity());
        let mut first = vec![code(100, 1), code(100, 1)];
        let mut second = vec![code(200, 1), code(300, 1)];
        first.iter_mut().for_each(|e| t.observe(e));
        t.finish(&mut first, Some(200));
        second.iter_mut().for_each(|e| t.observe(e));
        t.finish(&mut second, None);
        assert_eq!([times(&first), times(&second)].concat(), times(&at_once));
    }

    #[test]
    fn unknown_times_take_the_last_time_of_the_previous_finish() {
        let mut t = Timer::new(identity());
        let mut first = vec![code(100, 1), code(200, 1)];
        t.finish(&mut first, None);
        let mut second = vec![code(0, 1)];
        t.finish(&mut second, None);
        assert_eq!(times(&second), [200]);
        assert_eq!(t.stats.untimed, 0);
    }

    #[test]
    fn time_never_goes_back_across_finish_calls() {
        let mut t = Timer::new(identity());
        let mut first = vec![code(200, 1)];
        t.finish(&mut first, None);
        let mut second = vec![code(150, 1), code(250, 1)];
        t.finish(&mut second, None);
        assert_eq!(times(&second), [200, 250]);
        assert_eq!((t.stats.clamped, t.stats.max_clamp_ns), (1, 50));
    }
}
