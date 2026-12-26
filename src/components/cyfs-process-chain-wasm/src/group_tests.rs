//! Exercise real worker threads. Controlled blockers and an explicit first
//! poll put jobs into the queue without depending on Wasm or OS timing.
use std::sync::{Mutex, mpsc};

use tokio::sync::oneshot;

use super::*;

const LIMIT: Duration = Duration::from_secs(5);

fn limits(max_inflight: usize, weight: u16) -> WasmResourceGroup {
    WasmResourceGroup {
        max_inflight,
        max_running: 1,
        weight,
    }
}

fn load(rt: &WasmRuntime) -> WasmModule {
    let wasm = wat::parse_str(include_str!("../tests/functions.wat")).unwrap();
    rt.load(&wasm, WasmLimits::default()).unwrap()
}

async fn block(rt: &WasmRuntime) -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
    let (started, ready) = oneshot::channel();
    let (release, wait) = mpsc::channel();
    let rt = rt.clone();
    let task = tokio::spawn(async move {
        rt.run_worker(rt.acquire().unwrap(), LIMIT, move || {
            started.send(()).unwrap();
            wait.recv_timeout(LIMIT).unwrap();
            Ok(FunctionResult::Success(FunctionValue::Null))
        })
        .await
        .unwrap();
    });
    tokio::time::timeout(LIMIT, ready).await.unwrap().unwrap();
    (release, task)
}

async fn enqueue<F: std::future::Future>(future: F) -> std::pin::Pin<Box<F>> {
    let mut job = Box::pin(future);
    tokio::select! {
        biased;
        _ = &mut job => panic!("job should be queued"),
        _ = std::future::ready(()) => {}
    }
    job
}

#[tokio::test]
async fn slow_group_cannot_block_another_group_or_escape_via_aliases_or_inline() {
    let rt = WasmRuntime::with_resource_groups(
        3,
        2,
        BTreeMap::from([
            ("slow".into(), limits(2, 4)),
            ("default".into(), limits(2, 1)),
        ]),
    )
    .unwrap();
    let slow = rt.for_group("slow").unwrap();
    let module = load(&slow);
    let first = module.function("state").unwrap();
    let alias = module.function("state").unwrap();
    let inline = module
        .function_with_execution("state", WasmExecution::Inline)
        .unwrap();
    let other = load(&rt.for_group("slow").unwrap())
        .function("negative")
        .unwrap();
    let normal = load(&rt).function("state").unwrap();
    let clean = FunctionResult::Success(FunctionValue::Int(1));

    let (release, running) = block(&slow).await;
    assert!(
        inline
            .invoke(vec![])
            .await
            .unwrap_err()
            .contains("max_running")
    );
    let queued = enqueue(first.invoke(vec![])).await;
    let stats = slow.metrics().snapshot();
    assert_eq!(stats.runtime_id, rt.metrics().snapshot().runtime_id);
    let active = &stats.groups["slow"].counters;
    assert_eq!((active.inflight, active.queued, active.running), (2, 1, 1));
    assert_eq!(active.rejections["group_running"], 1);
    for f in [&alias, &other, &inline] {
        let err = f.invoke(vec![]).await.unwrap_err();
        assert!(
            err.contains("slow") && err.contains("max_inflight"),
            "{err}"
        );
    }
    // The second thread must bypass the higher-weight but saturated group.
    assert_eq!(normal.invoke(vec![]).await.unwrap(), clean);
    let last = rt.acquire().unwrap();
    let fallback = rt.for_group("default").unwrap();
    assert_eq!(
        normal.invoke(vec![]).await.unwrap_err(),
        "Wasm concurrency limit reached"
    );
    drop(last);
    release.send(()).unwrap();
    running.await.unwrap();
    assert_eq!(queued.await.unwrap(), clean);
    assert_eq!(inline.invoke(vec![]).await.unwrap(), clean);
    assert_eq!(alias.invoke(vec![]).await.unwrap(), clean);
    assert_eq!(rt.permits.available_permits(), 3);
    // Explicit and implicit default share two slots, even after global rejection.
    let _a = fallback.acquire().unwrap();
    let _b = rt.acquire().unwrap();
    assert!(
        normal
            .invoke(vec![])
            .await
            .unwrap_err()
            .contains("max_inflight")
    );
    assert!(slow.acquire().is_ok());
    let stats = rt.metrics().snapshot();
    let group = &stats.groups["slow"].counters;
    assert_eq!(group.rejections["group_inflight"], 3);
    assert_eq!(group.rejections["group_running"], 1);
    assert_eq!(group.successes, 3);
    assert_eq!(stats.totals.rejections["global_concurrency"], 1);
    assert_eq!(stats.totals.rejections["group_inflight"], 4);
    assert_eq!((group.inflight, group.queued, group.running), (0, 0, 0));
}

#[tokio::test]
async fn inline_completion_wakes_waiters_and_cancelled_jobs_return_both_permits() {
    let rt =
        WasmRuntime::with_resource_groups(2, 2, BTreeMap::from([("default".into(), limits(2, 1))]))
            .unwrap();
    let module = load(&rt);
    let function = module.function("state").unwrap();
    let held = rt.acquire().unwrap();
    let inline = rt
        .workers
        .as_ref()
        .unwrap()
        .try_inline(rt.group.as_ref().unwrap())
        .unwrap();
    let cancelled = enqueue(function.invoke(vec![])).await;
    drop(cancelled);
    let timeout = rt
        .load(
            &wat::parse_str(include_str!("../tests/functions.wat")).unwrap(),
            WasmLimits {
                worker_timeout_ms: 5,
                ..WasmLimits::default()
            },
        )
        .unwrap()
        .function("state")
        .unwrap();
    let error = timeout.invoke_classified(vec![]).await.unwrap_err();
    assert_eq!(error.kind, Kind::WorkerTimeout);
    let stats = rt.metrics().snapshot().totals;
    assert_eq!(
        (
            stats.calls,
            stats.cancelled,
            stats.failures["worker_timeout"]
        ),
        (2, 1, 1)
    );
    assert_eq!(
        (
            stats.dropped_before_start,
            stats.queued,
            stats.execution.count
        ),
        (2, 0, 0)
    );
    assert_eq!(stats.queue_wait.count, 2);
    assert!(stats.queue_wait.max_ns > 0);
    let queued = enqueue(function.invoke(vec![])).await;
    drop(inline);
    drop(held);
    assert_eq!(
        queued.await.unwrap(),
        FunctionResult::Success(FunctionValue::Int(1))
    );
    assert_eq!(rt.permits.available_permits(), 2);
    let stats = rt.metrics().snapshot().totals;
    assert_eq!((stats.inflight, stats.queued, stats.running), (0, 0, 0));
    assert_eq!(
        (
            stats.successes,
            stats.execution.count,
            stats.queue_wait.count
        ),
        (1, 1, 3)
    );
}

#[tokio::test]
async fn weighted_dispatch_preserves_each_groups_fifo_and_drains_the_tail() {
    let names = ["a", "b", "c"];
    let groups = BTreeMap::from([
        ("a".into(), limits(24, 4)),
        ("b".into(), limits(24, 2)),
        ("c".into(), limits(24, 1)),
    ]);
    let rt = WasmRuntime::with_resource_groups(73, 1, groups).unwrap();
    let scopes = names.map(|name| rt.for_group(name).unwrap());
    let (release, running) = block(&rt).await;
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut jobs = Vec::new();
    for (i, scope) in scopes.iter().enumerate() {
        for seq in 0..24 {
            let order = order.clone();
            let job = scope.run_worker(scope.acquire().unwrap(), LIMIT, move || {
                order.lock().unwrap().push((i, seq));
                Ok(FunctionResult::Success(FunctionValue::Null))
            });
            jobs.push(enqueue(job).await);
        }
    }
    release.send(()).unwrap();
    running.await.unwrap();
    for job in jobs {
        job.await.unwrap();
    }
    let mut counts = [0; 3];
    for (pos, &(i, seq)) in order.lock().unwrap().iter().enumerate() {
        assert_eq!(seq, counts[i]);
        counts[i] += 1;
        if pos == 34 {
            assert_eq!(counts, [20, 10, 5]);
        }
    }
    assert_eq!(counts, [24, 24, 24]);
    assert_eq!(rt.permits.available_permits(), 73);
}
