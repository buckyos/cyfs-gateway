//! Fixed-rate measurements. Shared with the deterministic tests in tests/.
use std::time::Duration;

// Compute each deadline from the original schedule. Rounding a period and
// accumulating it would introduce drift at rates that do not divide 1 GHz.
pub fn arrival(slot: u64, rate: u32) -> Duration {
    let rate = u64::from(rate);
    Duration::new(slot / rate, ((slot % rate) * 1_000_000_000 / rate) as u32)
}

pub struct Sample {
    pub worker: usize,
    pub service_ns: u64,
    pub wait_ns: u64,
}

pub struct Distribution {
    pub service: [u64; 3],
    pub wait: [u64; 3],
    pub total: [u64; 3],
    pub tail_by_worker: Vec<usize>,
    pub over_100us: usize,
}

pub fn percentiles(mut values: Vec<u64>) -> [u64; 3] {
    values.sort_unstable();
    [500, 990, 999].map(|p| {
        let rank = (values.len() as u64 * p).div_ceil(1000);
        values[rank as usize - 1]
    })
}

pub fn summarize(samples: &[Sample], workers: usize) -> Distribution {
    assert!(!samples.is_empty());
    let service = percentiles(samples.iter().map(|s| s.service_ns).collect());
    let wait = percentiles(samples.iter().map(|s| s.wait_ns).collect());
    let total = percentiles(samples.iter().map(|s| s.wait_ns + s.service_ns).collect());
    let mut tail_by_worker = vec![0; workers];
    let mut over_100us = 0;
    // Include every tie at the boundary, independent of thread join order.
    for s in samples {
        let elapsed = s.wait_ns + s.service_ns;
        if elapsed >= total[2] {
            tail_by_worker[s.worker] += 1;
        }
        if elapsed > 100_000 {
            over_100us += 1;
        }
    }
    Distribution {
        service,
        wait,
        total,
        tail_by_worker,
        over_100us,
    }
}
