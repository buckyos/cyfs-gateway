//! Per-runtime bounded counters. No request, export or error text is retained.
//! Logical caller outcomes and physical worker occupancy have different lifetimes.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use cyfs_process_chain::{FunctionErrorKind as Kind, FunctionResult};
use serde::Serialize;

use crate::{Outcome, WasmResourceGroup, resource::DEFAULT_GROUP};

static NEXT_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);

const BOUNDS_US: [u64; 12] = [
    10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 100_000, 1_000_000,
];
const REASONS: [Kind; 12] = [
    Kind::GlobalConcurrency,
    Kind::GroupInflight,
    Kind::GroupRunning,
    Kind::GroupBacklog,
    Kind::WorkerTimeout,
    Kind::WorkerFailure,
    Kind::FuelExhausted,
    Kind::MemoryLimit,
    Kind::GuestTrap,
    Kind::InvalidInput,
    Kind::InvalidOutput,
    Kind::Runtime,
];

#[derive(Default)]
struct Timing {
    count: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicU64,
    buckets: [AtomicU64; BOUNDS_US.len()],
}

#[derive(Default, Debug, Serialize)]
pub struct WasmTiming {
    pub count: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    /// Cumulative counts at the upper bounds in WasmMetricsSnapshot.
    pub buckets: [u64; BOUNDS_US.len()],
}

impl Timing {
    fn record(&self, elapsed: Duration) {
        let ns = elapsed.as_nanos() as u64;
        let i = BOUNDS_US.partition_point(|&limit| limit * 1000 < ns);
        if let Some(bucket) = self.buckets.get(i) {
            bucket.fetch_add(1, Relaxed);
        }
        self.total_ns.fetch_add(ns, Relaxed);
        self.max_ns.fetch_max(ns, Relaxed);
        self.count.fetch_add(1, Relaxed);
    }

    fn snapshot(&self, total: &mut WasmTiming) -> WasmTiming {
        let mut snapshot = WasmTiming {
            count: self.count.load(Relaxed),
            total_ns: self.total_ns.load(Relaxed),
            max_ns: self.max_ns.load(Relaxed),
            ..Default::default()
        };
        total.count += snapshot.count;
        total.total_ns += snapshot.total_ns;
        total.max_ns = total.max_ns.max(snapshot.max_ns);
        let mut count = 0;
        for (i, bucket) in self.buckets.iter().enumerate() {
            count += bucket.load(Relaxed);
            snapshot.buckets[i] = count;
            total.buckets[i] += count;
        }
        snapshot
    }
}

#[derive(Default)]
pub(super) struct Counters {
    calls: AtomicU64,
    inflight: AtomicU64,
    queued: AtomicU64,
    running: AtomicU64,
    successes: AtomicU64,
    business_errors: AtomicU64,
    cancelled: AtomicU64,
    dropped_before_start: AtomicU64,
    fallback_running: AtomicU64,
    fallback_backlog: AtomicU64,
    errors: [AtomicU64; REASONS.len()],
    queue_wait: Timing,
    execution: Timing,
}

#[derive(Default, Debug, Serialize)]
pub struct WasmCounters {
    pub calls: u64,
    pub inflight: u64,
    pub queued: u64,
    pub running: u64,
    pub successes: u64,
    pub business_errors: u64,
    pub cancelled: u64,
    pub dropped_before_start: u64,
    /// Admitted Inline calls redirected to the group queue, by reason.
    /// These are dispatch decisions, not additional calls or rejections.
    pub inline_fallbacks: BTreeMap<&'static str, u64>,
    pub rejections: BTreeMap<&'static str, u64>,
    pub failures: BTreeMap<&'static str, u64>,
    pub queue_wait: WasmTiming,
    pub execution: WasmTiming,
}

impl Counters {
    fn snapshot(&self, total: &mut WasmCounters) -> WasmCounters {
        let mut group = WasmCounters::default();
        macro_rules! read {
            ($($field:ident),*) => {$(
                group.$field = self.$field.load(Relaxed);
                total.$field += group.$field;
            )*};
        }
        read!(
            calls,
            inflight,
            queued,
            running,
            successes,
            business_errors,
            cancelled,
            dropped_before_start
        );
        for (kind, count) in [
            (Kind::GroupRunning, &self.fallback_running),
            (Kind::GroupBacklog, &self.fallback_backlog),
        ] {
            let value = count.load(Relaxed);
            group.inline_fallbacks.insert(kind.as_str(), value);
            *total.inline_fallbacks.entry(kind.as_str()).or_default() += value;
        }
        for (kind, count) in REASONS.iter().zip(&self.errors) {
            let value = count.load(Relaxed);
            let (local, all) = if kind.is_rejection() {
                (&mut group.rejections, &mut total.rejections)
            } else {
                (&mut group.failures, &mut total.failures)
            };
            local.insert(kind.as_str(), value);
            *all.entry(kind.as_str()).or_default() += value;
        }
        group.queue_wait = self.queue_wait.snapshot(&mut total.queue_wait);
        group.execution = self.execution.snapshot(&mut total.execution);
        group
    }

    pub(super) fn begin(&self) -> Caller<'_> {
        self.calls.fetch_add(1, Relaxed);
        Caller(Some(self))
    }
}

pub(super) struct Caller<'a>(Option<&'a Counters>);

impl Caller<'_> {
    pub(super) fn finish(mut self, result: &Outcome) {
        let c = self.0.take().unwrap();
        let counter = match result {
            Ok(FunctionResult::Success(_)) => &c.successes,
            Ok(FunctionResult::Error(_)) => &c.business_errors,
            Err(e) => {
                &c.errors[REASONS
                    .iter()
                    .position(|&k| k == e.kind)
                    .unwrap_or(REASONS.len() - 1)]
            }
        };
        counter.fetch_add(1, Relaxed);
    }
}

impl Drop for Caller<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0 {
            c.cancelled.fetch_add(1, Relaxed);
        }
    }
}

// Travels with the permits, even after the caller times out or is dropped.
pub(super) struct Activity {
    counters: Arc<Counters>,
    queued: Option<Instant>,
}

impl Activity {
    pub(super) fn admitted(counters: &Arc<Counters>) -> Self {
        counters.inflight.fetch_add(1, Relaxed);
        Self {
            counters: counters.clone(),
            queued: None,
        }
    }

    pub(super) fn enqueue(&mut self) {
        self.queued = Some(Instant::now());
        self.counters.queued.fetch_add(1, Relaxed);
    }

    pub(super) fn enqueue_fallback(&mut self, reason: Kind) {
        let counter = match reason {
            Kind::GroupRunning => &self.counters.fallback_running,
            Kind::GroupBacklog => &self.counters.fallback_backlog,
            _ => unreachable!("only a busy Inline slot can fall back"),
        };
        counter.fetch_add(1, Relaxed);
        self.enqueue();
    }

    fn leave_queue(&mut self) -> bool {
        if let Some(at) = self.queued.take() {
            self.counters.queued.fetch_sub(1, Relaxed);
            self.counters.queue_wait.record(at.elapsed());
            return true;
        }
        false
    }

    pub(super) fn start(&mut self) -> Execution<'_> {
        self.leave_queue();
        self.counters.running.fetch_add(1, Relaxed);
        Execution {
            counters: &self.counters,
            started: Instant::now(),
        }
    }
}

// Stop the execution clock before taking the scheduler lock to release a slot.
#[must_use]
pub(super) struct Execution<'a> {
    counters: &'a Counters,
    started: Instant,
}

impl Drop for Execution<'_> {
    fn drop(&mut self) {
        self.counters.execution.record(self.started.elapsed());
        self.counters.running.fetch_sub(1, Relaxed);
    }
}

impl Drop for Activity {
    fn drop(&mut self) {
        if self.leave_queue() {
            self.counters.dropped_before_start.fetch_add(1, Relaxed);
        }
        self.counters.inflight.fetch_sub(1, Relaxed);
    }
}

/// A read-only handle. Holding it does not keep workers or compiled code alive.
pub struct WasmMetrics {
    runtime_id: u64,
    started: Instant,
    max_inflight: usize,
    worker_threads: Option<usize>,
    grouped: bool,
    groups: BTreeMap<String, (WasmResourceGroup, Arc<Counters>)>,
}

#[derive(Debug, Serialize)]
pub struct WasmMetricsSnapshot {
    /// Unique within this process. Changes when a reload replaces the runtime.
    pub runtime_id: u64,
    pub uptime_ms: u64,
    pub max_inflight: usize,
    pub worker_threads: Option<usize>,
    pub grouped: bool,
    pub bucket_upper_us: &'static [u64],
    pub totals: WasmCounters,
    pub groups: BTreeMap<String, WasmGroupSnapshot>,
}

#[derive(Debug, Serialize)]
pub struct WasmGroupSnapshot {
    pub limits: WasmResourceGroup,
    #[serde(flatten)]
    pub counters: WasmCounters,
}

impl WasmMetrics {
    pub(super) fn new(
        max_inflight: usize,
        worker_threads: Option<usize>,
        groups: &BTreeMap<String, WasmResourceGroup>,
    ) -> Arc<Self> {
        let mut metrics = Self {
            runtime_id: NEXT_RUNTIME_ID.fetch_add(1, Relaxed),
            started: Instant::now(),
            max_inflight,
            worker_threads,
            grouped: !groups.is_empty(),
            groups: groups
                .iter()
                .map(|(name, limits)| (name.clone(), (*limits, Arc::default())))
                .collect(),
        };
        metrics
            .groups
            .entry(DEFAULT_GROUP.into())
            .or_insert_with(|| {
                (
                    WasmResourceGroup::unrestricted(max_inflight),
                    Arc::default(),
                )
            });
        Arc::new(metrics)
    }

    pub(super) fn counters(&self, group: &str) -> Arc<Counters> {
        self.groups[group].1.clone()
    }

    /// Non-blocking observational snapshot. Cross-counter invariants hold
    /// after quiescence, not necessarily during concurrent updates.
    pub fn snapshot(&self) -> WasmMetricsSnapshot {
        let mut totals = WasmCounters::default();
        let groups = self
            .groups
            .iter()
            .map(|(name, (limits, counters))| {
                (
                    name.clone(),
                    WasmGroupSnapshot {
                        limits: *limits,
                        counters: counters.snapshot(&mut totals),
                    },
                )
            })
            .collect();
        WasmMetricsSnapshot {
            runtime_id: self.runtime_id,
            uptime_ms: self.started.elapsed().as_millis() as u64,
            max_inflight: self.max_inflight,
            worker_threads: self.worker_threads,
            grouped: self.grouped,
            bucket_upper_us: &BOUNDS_US,
            totals,
            groups,
        }
    }
}

#[test]
fn timings_include_exact_boundaries_and_retain_overflow_in_totals() {
    let mut total = WasmTiming::default();
    let first = Timing::default();
    first.record(Duration::from_nanos(10_000));
    first.record(Duration::from_nanos(10_001));
    let group = first.snapshot(&mut total);
    assert_eq!(&group.buckets[..2], &[1, 2]);
    let second = Timing::default();
    second.record(Duration::from_nanos(1_000_000_001));
    second.record(Duration::ZERO);
    second.snapshot(&mut total);
    assert_eq!(total.count, 4);
    assert_eq!(total.max_ns, 1_000_000_001);
    assert_eq!(total.total_ns, 1_000_020_002);
    assert_eq!(total.buckets[0], 2);
    assert!(total.buckets[1..].iter().all(|&n| n == 3));
}
