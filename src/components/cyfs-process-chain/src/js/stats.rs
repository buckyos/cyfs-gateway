//! Optional, per-registration statistics. Only the JS worker writes to a
//! command's counters. Readers never wait on the JS queue or run JS.
use std::collections::BTreeMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use super::exec::JsExecError;

const LIMITS_NS: [u64; 9] = [
    1_000,
    5_000,
    10_000,
    50_000,
    100_000,
    500_000,
    1_000_000,
    10_000_000,
    100_000_000,
];

fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct JsLatencyStats {
    pub total_ns: u64,
    pub max_ns: u64,
    /// Non-cumulative counts. The last bucket contains values above all limits.
    pub buckets: [u64; LIMITS_NS.len() + 1],
}

impl JsLatencyStats {
    fn record(&mut self, ns: u64) {
        self.total_ns = self.total_ns.saturating_add(ns);
        self.max_ns = self.max_ns.max(ns);
        let index = LIMITS_NS.partition_point(|&upper| upper < ns);
        self.buckets[index] = self.buckets[index].saturating_add(1);
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct JsCommandStats {
    /// Completed executions, including errors. A JS false result is a normal decision.
    pub calls: u64,
    /// Mean completion rate since this collector was created.
    pub calls_per_second: f64,
    /// All execution errors, including JS exceptions, bridge errors and Rust panics.
    pub errors: u64,
    pub exceptions: u64,
    pub panics: u64,
    pub queue_wait: JsLatencyStats,
    pub execution: JsLatencyStats,
}

#[derive(Debug, Serialize)]
pub struct JsRuntimeStatsSnapshot {
    /// Unique within the process. A reload can install a new collector.
    pub generation: u64,
    pub started_at_unix_ms: u64,
    pub elapsed_ns: u64,
    pub bucket_upper_bounds_ns: [u64; LIMITS_NS.len()],
    pub commands: BTreeMap<String, JsCommandStats>,
}

pub(super) type CommandCounter = Arc<Mutex<JsCommandStats>>;

struct Registry {
    generation: u64,
    started_at_unix_ms: u64,
    start: Instant,
    commands: Mutex<BTreeMap<String, CommandCounter>>,
}

/// Create one collector per set of commands. Clones share counters. No request
/// arguments, return values or exception messages are retained.
#[derive(Clone)]
pub struct JsRuntimeStats(Arc<Registry>);

impl Default for JsRuntimeStats {
    fn default() -> Self {
        static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
        Self(Arc::new(Registry {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            started_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            start: Instant::now(),
            commands: Mutex::new(BTreeMap::new()),
        }))
    }
}

impl JsRuntimeStats {
    pub(super) fn register(&self, name: &str) -> CommandCounter {
        self.0
            .commands
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .clone()
    }

    /// Non-destructive, consistent per command. To measure a recent interval,
    /// divide the difference in calls by the difference in elapsed time.
    pub fn snapshot(&self) -> JsRuntimeStatsSnapshot {
        let mut commands: BTreeMap<_, _> = self
            .0
            .commands
            .lock()
            .unwrap()
            .iter()
            .map(|(name, counter)| (name.clone(), counter.lock().unwrap().clone()))
            .collect();
        let elapsed = self.0.start.elapsed();
        if !elapsed.is_zero() {
            for command in commands.values_mut() {
                command.calls_per_second = command.calls as f64 / elapsed.as_secs_f64();
            }
        }
        JsRuntimeStatsSnapshot {
            generation: self.0.generation,
            started_at_unix_ms: self.0.started_at_unix_ms,
            elapsed_ns: nanos(elapsed),
            bucket_upper_bounds_ns: LIMITS_NS,
            commands,
        }
    }
}

pub(super) struct QueuedCall {
    counter: CommandCounter,
    enqueued: Instant,
}

impl QueuedCall {
    pub(super) fn new(counter: &CommandCounter) -> Self {
        Self {
            counter: counter.clone(),
            enqueued: Instant::now(),
        }
    }

    pub(super) fn measure<T>(
        self,
        execute: impl FnOnce() -> Result<T, JsExecError>,
    ) -> Result<T, JsExecError> {
        let start = Instant::now();
        // Preserve the worker's existing panic boundary. Publish before the
        // reply, even if the requester stopped waiting after enqueue.
        let outcome = panic::catch_unwind(AssertUnwindSafe(execute));
        let elapsed = start.elapsed();
        {
            let mut stats = self.counter.lock().unwrap();
            stats.calls = stats.calls.saturating_add(1);
            stats
                .queue_wait
                .record(nanos(start.duration_since(self.enqueued)));
            stats.execution.record(nanos(elapsed));
            if !matches!(outcome, Ok(Ok(_))) {
                stats.errors = stats.errors.saturating_add(1);
                match &outcome {
                    Ok(Err(e)) if e.exception => {
                        stats.exceptions = stats.exceptions.saturating_add(1)
                    }
                    Err(_) => stats.panics = stats.panics.saturating_add(1),
                    _ => {}
                }
            }
        }
        match outcome {
            Ok(result) => result,
            Err(payload) => panic::resume_unwind(payload),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_stats_bucket_edges_and_saturation() {
        let mut latencies = JsLatencyStats::default();
        for limit in LIMITS_NS {
            latencies.record(limit);
            latencies.record(limit + 1);
        }
        assert_eq!(latencies.buckets, [1, 2, 2, 2, 2, 2, 2, 2, 2, 1]);
        latencies.record(u64::MAX);
        latencies.record(1);
        assert_eq!(latencies.total_ns, u64::MAX);
        assert_eq!(latencies.max_ns, u64::MAX);
    }

    #[test]
    fn js_stats_separate_queue_and_execution_and_resume_panics() {
        let registry = JsRuntimeStats::default();
        let counter = registry.register("slow");
        let queued = QueuedCall::new(&counter);
        std::thread::sleep(Duration::from_millis(2));
        let panic = panic::catch_unwind(|| {
            let _: Result<(), _> = queued.measure(|| {
                // A reader must not wait for command completion.
                assert_eq!(registry.snapshot().commands["slow"].calls, 0);
                std::thread::sleep(Duration::from_millis(1));
                panic!("simulated worker panic")
            });
        });
        assert_eq!(
            panic.unwrap_err().downcast_ref::<&str>(),
            Some(&"simulated worker panic")
        );
        let snapshot = registry.snapshot();
        let command = &snapshot.commands["slow"];
        assert_eq!(
            (
                command.calls,
                command.errors,
                command.exceptions,
                command.panics
            ),
            (1, 1, 0, 1)
        );
        assert!(command.queue_wait.total_ns >= 2_000_000);
        assert!(command.execution.total_ns >= 1_000_000);
        assert!(command.execution.total_ns + command.queue_wait.total_ns <= snapshot.elapsed_ns);
    }
}
