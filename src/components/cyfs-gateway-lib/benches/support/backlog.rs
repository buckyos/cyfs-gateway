//! Queue statistics over planned arrivals. Input is in request order even
//! when concurrent HTTP/2 responses complete in a different order.
use super::rate::arrival;
use std::time::Duration;

#[derive(Clone, Copy)]
pub struct Schedule {
    pub runs: usize,
    pub rate: u32,
    pub burst: Option<u32>,
}

impl Schedule {
    pub fn due(&self, i: usize) -> Duration {
        let Some(burst) = self.burst else {
            return arrival(i as u64, self.rate);
        };
        let third = self.runs / 3;
        // Compute each offset from its phase boundary, without accumulating
        // rounded periods or resetting the clock after an overload.
        arrival(i.min(third) as u64, self.rate)
            + arrival(i.saturating_sub(third).min(third) as u64, burst)
            + arrival(i.saturating_sub(2 * third) as u64, self.rate)
    }

    pub fn cooldown(&self) -> Option<Duration> {
        self.burst.map(|_| self.due(2 * (self.runs / 3)))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Completion {
    pub due: u64,
    pub end: u64,
}

#[derive(Default, Debug)]
pub struct Backlog {
    pub peak: usize,
    pub censored: usize,
    pub recovery: Vec<u64>,
}

// High watermark = age of the oldest outstanding request. The low watermark
// is half of that age. Recovery is measured from peak age until low water.
// Never credit a recovery observed only after scheduled arrivals have ended.
pub fn backlog(samples: &[Completion], stop: u64, high: u64) -> Backlog {
    let mut out = Backlog::default();
    let mut ends: Vec<_> = samples.iter().map(|s| s.end).collect();
    ends.sort_unstable();
    let mut done = 0;
    let mut frontier = 0;
    let mut peak = None;
    for (i, s) in samples.iter().enumerate() {
        while done < ends.len() && ends[done] <= s.due {
            done += 1;
        }
        out.peak = out.peak.max(i + 1 - done);

        // All requests through i have finished at the prefix maximum.
        // A later, faster HTTP/2 stream cannot clear an earlier straggler.
        frontier = frontier.max(s.end).min(stop);
        let age = frontier - s.due;
        if age >= high && peak.is_none_or(|(old, _)| age > old) {
            peak = Some((age, frontier));
        }
        let next = samples.get(i + 1).map_or(stop, |x| x.due);
        if frontier < stop
            && frontier.saturating_sub(next) <= high / 2
            && let Some((_, time)) = peak.take()
        {
            out.recovery.push(frontier - time);
        }
    }
    out.censored = usize::from(peak.is_some());
    out
}

// Time after the burst when no outstanding request is older than low.
// New arrivals during recovery count too. None means still backlogged at stop.
pub fn cooldown(samples: &[Completion], start: u64, stop: u64, low: u64) -> Option<u64> {
    let mut now = start;
    for s in samples {
        if now.saturating_sub(s.due) <= low {
            break;
        }
        now = now.max(s.end);
        if now >= stop {
            return None;
        }
    }
    Some(now - start)
}
