#[path = "../benches/support/backlog.rs"]
mod backlog;
#[path = "../benches/support/connections.rs"]
mod connections;
#[allow(dead_code)]
#[path = "../benches/support/rate.rs"]
mod rate;
#[allow(dead_code)]
#[path = "../benches/support/requests.rs"]
mod requests;

use backlog::{Completion, Schedule, backlog, cooldown};
use connections::{
    Config,
    placement::{Placement, Pools, delta},
    run_connections,
};
use cyfs_gateway_lib::{HttpServer, ServerError, ServerManager, ServerResult, StreamInfo};
use http::{Response, Version};
use http_body_util::combinators::BoxBody;
use hyper::body::Bytes;
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn config(h2: bool) -> Config {
    Config {
        case: "http_root_pre_post",
        h2,
        handler_timing: true,
        workers: 2,
        clients: 2,
        streams: 4,
        connections: 2,
        schedule: Schedule {
            runs: 96,
            rate: 50000,
            burst: Some(200000),
        },
    }
}
fn timeline(events: &[(u64, u64)]) -> Vec<Completion> {
    events
        .iter()
        .map(|&(due, end)| Completion { due, end })
        .collect()
}

#[test]
fn roundtrip_tail_includes_ties_and_excludes_client_wait() {
    use connections::{Handler, Sample, roundtrip_tail};
    use std::time::Instant;

    let due = Instant::now();
    let sample = |id, wait, ingress, handler, response| {
        let sent = due + Duration::from_micros(wait);
        let start = sent + Duration::from_micros(ingress);
        let end = start + Duration::from_micros(handler);
        Sample {
            id,
            due,
            queued: due,
            sent,
            handler: Some(Handler {
                start,
                end,
                worker: std::thread::current().id(),
            }),
            end: end + Duration::from_micros(response),
        }
    };
    let mut samples = [
        sample(0, 1000, 1, 1, 1),
        sample(1, 0, 5, 2, 3),
        sample(2, 1, 1, 5, 4),
        sample(3, 2, 2, 5, 13),
    ];
    let threshold = Duration::from_micros(10);
    assert_eq!(
        roundtrip_tail(&samples, threshold),
        (3, Some([20.0, 30.0, 50.0]))
    );
    samples[1].handler = None;
    assert_eq!(roundtrip_tail(&samples, threshold), (3, None));
    assert_eq!(roundtrip_tail(&[], threshold), (0, None));
    assert_eq!(
        roundtrip_tail(&[sample(0, 0, 0, 0, 0)], Duration::ZERO),
        (1, None)
    );
}

#[test]
fn burst_preserves_phase_boundaries_and_handles_a_partial_third() {
    let sched = Schedule {
        runs: 10,
        rate: 3,
        burst: Some(6),
    };
    assert_eq!(sched.due(3), Duration::from_secs(1));
    assert_eq!(sched.cooldown(), Some(Duration::from_millis(1500)));
    assert_eq!(sched.due(9), Duration::from_millis(2500));
    assert_eq!(sched.due(10).as_nanos(), 2_833_333_333);
    let fixed = Schedule {
        burst: None,
        ..sched
    };
    assert_eq!(fixed.cooldown(), None);
    assert_eq!(fixed.due(9), Duration::from_secs(3));
}

#[test]
fn out_of_order_streams_do_not_release_a_stalled_head() {
    let events = timeline(&[
        (0, 120),
        (20, 30),
        (40, 135),
        (60, 90),
        (80, 140),
        (100, 150),
    ]);
    let b = backlog(&events, 200, 100);
    assert_eq!(b.peak, 4);
    // At t=120 the oldest remaining request was due at t=40.
    // At t=135 it was due at t=80. Only t=140 is below low water.
    assert_eq!(b.recovery, [20]);
    assert_eq!(b.censored, 0);
    assert_eq!(cooldown(&events, 110, 200, 50), Some(30));
}

#[test]
fn later_peak_and_low_water_equality_define_recovery() {
    let events = timeline(&[
        (0, 100),
        (10, 135),
        (45, 140),
        (90, 143),
        (100, 148),
        (200, 301),
    ]);
    let b = backlog(&events, 320, 100);
    // Second request sets a new peak at t=135. At t=140 oldest age is 50.
    assert_eq!(b.recovery, [5, 0]);
    assert_eq!(b.censored, 0);
}

#[test]
fn post_load_drain_is_not_recovery_under_load() {
    let events = timeline(&[(0, 140), (20, 190), (40, 200), (60, 105)]);
    let b = backlog(&events, 180, 100);
    assert!(b.recovery.is_empty());
    assert_eq!(b.censored, 1);
    assert_eq!(cooldown(&events, 120, 180, 50), None);
    let short = timeline(&[(0, 10), (10, 20)]);
    let b = backlog(&short, 20, 100);
    assert_eq!(b.peak, 1);
    assert_eq!(b.censored, 0);
    assert!(b.recovery.is_empty());
    assert_eq!(cooldown(&short, 10, 20, 50), Some(0));
}

#[test]
fn persistent_routes_preserve_host_post_headers_and_timing() {
    for h2 in [false, true] {
        let cfg = config(h2);
        let run = connections::measure(
            cfg,
            &Placement::new("free", vec![], cfg.workers, cfg.clients).unwrap(),
            [None, None],
        );
        assert_eq!(run.samples.len(), cfg.schedule.runs);
        assert!((1..=cfg.limit()).contains(&run.max_inflight));
        if let Some([cpu, _]) = run.gateway.scheduler {
            assert!(cpu > 0);
        }
        let (count, shares) = connections::roundtrip_tail(&run.samples, Duration::ZERO);
        assert_eq!(count, run.samples.len());
        assert!((shares.unwrap().iter().sum::<f64>() - 100.0).abs() < 1e-9);
        for (i, s) in run.samples.iter().enumerate() {
            assert_eq!(s.due, run.start + cfg.schedule.due(i));
            let handler = s.handler.unwrap();
            assert!(s.queued >= s.due && s.sent >= s.queued && handler.start >= s.sent);
            assert!(handler.end >= handler.start && s.end >= handler.end);
            let _worker = handler.worker;
        }
    }
}

#[test]
fn uninstrumented_connections_still_validate_responses_and_collect_client_times() {
    for h2 in [false, true] {
        let cfg = Config {
            handler_timing: false,
            ..config(h2)
        };
        let run = connections::measure(
            cfg,
            &Placement::new("free", vec![], cfg.workers, cfg.clients).unwrap(),
            [None, None],
        );
        assert_eq!(run.samples.len(), cfg.schedule.runs);
        assert_eq!(
            connections::roundtrip_tail(&run.samples, Duration::ZERO),
            (run.samples.len(), None)
        );
        for s in run.samples {
            assert!(s.handler.is_none());
            assert!(s.due <= s.queued && s.queued <= s.sent && s.sent <= s.end);
        }
    }
}

// Hold the first two measured HTTP/2 requests inside the server. Sequential
// client submission, fallback to HTTP/1, or a stalled driver would time out.
struct Pair {
    inner: Arc<dyn HttpServer>,
    calls: AtomicUsize,
    gate: tokio::sync::Barrier,
}

#[async_trait::async_trait]
impl HttpServer for Pair {
    fn id(&self) -> String {
        self.inner.id()
    }
    fn http_version(&self) -> Version {
        Version::HTTP_2
    }
    fn http3_port(&self) -> Option<u16> {
        None
    }
    async fn serve_request(
        &self,
        req: requests::Request,
        info: StreamInfo,
    ) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
        let i = self.calls.fetch_add(1, Ordering::Relaxed);
        if (connections::WARMUP..connections::WARMUP + 2).contains(&i) {
            self.gate.wait().await;
        }
        self.inner.serve_request(req, info).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_http2_streams_reach_the_server_on_one_socket() {
    let manager = Arc::new(ServerManager::new());
    let inner = requests::server_version(&manager, requests::DOT_ROUTE, false, "HTTP/2").await;
    let server = Arc::new(Pair {
        inner,
        calls: AtomicUsize::new(0),
        gate: tokio::sync::Barrier::new(2),
    });
    let cfg = Config {
        connections: 1,
        streams: 2,
        ..config(true)
    };
    let run = tokio::time::timeout(
        Duration::from_secs(10),
        run_connections(
            cfg,
            tokio::runtime::Handle::current(),
            &Pools::default(),
            server.clone(),
            requests::HOST_LOCATION,
            false,
        ),
    )
    .await
    .unwrap();
    assert_eq!(run.max_inflight, 2);
    assert_eq!(
        server.calls.load(Ordering::Relaxed),
        connections::WARMUP + cfg.schedule.runs
    );
}

#[test]
fn scheduler_deltas_do_not_turn_missing_or_reset_counters_into_zero() {
    assert_eq!(delta(Some([8, 11]), Some([13, 11])), Some([5, 0]));
    assert_eq!(delta(None, Some([13, 11])), None);
    assert_eq!(delta(Some([8, 11]), Some([13, 10])), None);
    assert_eq!(delta(Some([8, 11]), Some([7, 15])), None);
    assert_eq!(delta(Some([8, 11]), Some([8, 11])), None);
    assert!(Placement::new("free", vec![0], 1, 1).is_err());
    assert!(Placement::new("unknown", vec![], 1, 1).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn placements_use_distinct_allowed_cpus_and_leave_the_caller_alone() {
    use connections::placement::allowed_cpus;
    let allowed = allowed_cpus().unwrap();
    assert!(Placement::new("worker", vec![allowed[0]; 3], 1, 1).is_err());
    assert!(Placement::new("worker", vec![allowed[0]], 1, 1).is_err());
    assert!(Placement::new("group", vec![usize::MAX, 0, 1], 1, 1).is_err());
    if allowed.len() < 4 {
        return;
    }
    let order: Vec<_> = allowed.iter().rev().take(4).copied().collect();
    for mode in ["producer", "group", "worker"] {
        let layout = Placement::new(mode, order.clone(), 2, 1).unwrap();
        assert_eq!(layout.mode, mode);
        assert_eq!(layout.producer(), &order[3..]);
        match mode {
            "producer" => {
                assert_eq!(layout.mask(0, 2, 0), &order[..3]);
                assert_eq!(layout.mask(2, 1, 0), &order[..3]);
            }
            "group" => {
                assert_eq!(layout.mask(0, 2, 1), &order[..2]);
                assert_eq!(layout.mask(2, 1, 0), &order[2..3]);
            }
            _ => {
                assert_eq!(layout.mask(0, 2, 1), &order[1..2]);
                assert_eq!(layout.mask(2, 1, 0), &order[2..3]);
            }
        }
        let cfg = Config {
            clients: 1,
            ..config(mode == "worker")
        };
        let run = connections::measure(cfg, &layout, [Some(8), Some(17)]);
        assert_eq!(run.samples.len(), cfg.schedule.runs);
        assert_eq!(allowed_cpus().unwrap(), allowed);
        for snapshot in [run.gateway, run.client] {
            if let Some([busy, _]) = snapshot.tokio {
                assert!(busy > 0);
            }
        }
        if let Some([cpu, _]) = run.producer {
            assert!(cpu > 0);
        }
    }
}

#[test]
fn serial_peak_separates_accumulation_from_one_late_response() {
    let cases = [
        [0, 1, 3, 14],
        [10, 13, 15, 28], // producer lateness hidden by previous response
        [20, 30, 31, 45], // only two more ns of exposed producer lateness
        [60, 60, 61, 73], // new busy period
    ];
    let p = backlog::serial_peak(cases.into_iter(), 10);
    assert_eq!(p.count, 3);
    assert_eq!(p.elapsed, 45);
    assert_eq!((p.producer, p.submit, p.roundtrip), (3, 4, 38));
    assert_eq!(p.longest_roundtrip, 14);
    assert_eq!(p.capped_peak, 21);
    assert_eq!(p.immediate_peak, 24);
    let no_cap = backlog::serial_peak(cases.into_iter(), 100);
    assert_eq!(no_cap.capped_peak, 25);
}

#[test]
fn serial_peak_resets_at_an_idle_boundary_but_replays_the_whole_connection() {
    let cases = [[0, 0, 0, 12], [12, 12, 12, 37], [40, 50, 57, 59]];
    let p = backlog::serial_peak(cases.into_iter(), 3);
    assert_eq!((p.count, p.elapsed, p.roundtrip), (1, 25, 25));
    assert_eq!((p.capped_peak, p.immediate_peak), (19, 25));
}
