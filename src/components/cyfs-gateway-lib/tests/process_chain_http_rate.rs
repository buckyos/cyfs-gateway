#[path = "../benches/support/rate.rs"]
mod rate;

use rate::{Sample, arrival, summarize};
use std::time::Duration;

#[test]
fn staggered_slots_keep_the_original_rate_without_drift() {
    assert_eq!(arrival(0, 320_000), Duration::ZERO);
    assert_eq!(arrival(1, 320_000).as_nanos(), 3_125);
    assert_eq!(arrival(4, 320_000).as_nanos(), 12_500);
    assert_eq!(arrival(1, 3).as_nanos(), 333_333_333);
    assert_eq!(arrival(3, 3), Duration::from_secs(1));
    assert_eq!(
        arrival(30_000_000_000, 3),
        Duration::from_secs(10_000_000_000)
    );
}

#[test]
fn end_to_end_percentiles_use_the_same_requests_and_include_tail_ties() {
    let mut samples: Vec<_> = (0..1000)
        .map(|i| Sample {
            worker: i % 4,
            service_ns: i as u64 + 1,
            wait_ns: 0,
        })
        .collect();
    // Two different workers tie at p99.9. The slowest sample is almost
    // entirely queueing, on the same worker as one of the tied samples.
    samples[0].wait_ns = 99_999;
    samples[4].wait_ns = 100_000;
    samples[9].service_ns = 100_000;
    let d = summarize(&samples, 4);
    assert_eq!(d.service, [501, 991, 1_000]);
    assert_eq!(d.wait, [0, 0, 99_999]);
    assert_eq!(d.total, [503, 993, 100_000]);
    assert_eq!(d.tail_by_worker, [2, 1, 0, 0]);
    assert_eq!(d.over_100us, 1);
    samples.reverse();
    assert_eq!(summarize(&samples, 4).tail_by_worker, d.tail_by_worker);
}

#[test]
fn a_short_smoke_run_uses_the_maximum_for_p999() {
    let d = summarize(
        &[Sample {
            worker: 0,
            service_ns: 7,
            wait_ns: 3,
        }],
        1,
    );
    assert_eq!(d.total, [10; 3]);
    assert_eq!(d.tail_by_worker, [1]);
}
