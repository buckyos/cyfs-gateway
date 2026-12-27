//! Collectors are read and checked only after timing each batch.
use std::hint::black_box;
use std::time::Instant;

use cyfs_process_chain::{FunctionError, FunctionErrorKind as Kind, FunctionResult, FunctionValue};
use cyfs_process_chain_wasm::{
    WasmExecution, WasmMetrics, WasmResourceGroup, WasmRuntime, benchmark,
};
use serde_json::{Value, json};

use super::{Clock, latency, memory, wasm, workload};

pub fn verify(metrics: &WasmMetrics, n: usize, worker: bool, rejection: Option<Kind>) {
    let stats = metrics.snapshot().totals;
    let recorded = match std::env::var("CYFS_BENCH_RECORD").as_deref() {
        Ok("on") => n as u64,
        Ok("off") => 0,
        _ => panic!("launch with metrics.py"),
    };
    let success = if rejection.is_some() { 0 } else { recorded };
    assert_eq!(stats.calls, recorded);
    assert_eq!(stats.successes, success);
    assert_eq!(stats.execution.count, success);
    assert_eq!(stats.queue_wait.count, if worker { success } else { 0 });
    assert_eq!((stats.inflight, stats.running, stats.queued), (0, 0, 0));
    if let Some(kind) = rejection {
        assert_eq!(stats.rejections[kind.as_str()], recorded);
    }
}

fn read_metrics(groups: usize, n: usize) -> Value {
    let limits = WasmResourceGroup {
        max_inflight: 4,
        max_running: 2,
        weight: 1,
    };
    let mut config = (1..groups)
        .map(|i| (format!("app-{i:03}"), limits))
        .collect::<std::collections::BTreeMap<_, _>>();
    config.insert("default".into(), limits);
    let runtime = WasmRuntime::with_resource_groups(4, 2, config).unwrap();
    let collector = runtime.metrics();
    assert_eq!(collector.snapshot().groups.len(), groups);
    let encode = || {
        let reply = json!({"version": 1, "wasm": collector.snapshot()});
        serde_json::to_vec(&reply).unwrap()
    };
    let mut result = json!({
        "bytes":encode().len(),
        "counter_bytes":benchmark::counters_bytes(),
    });
    for (key, wire) in [("snapshot", false), ("json", true)] {
        let sample = || {
            if wire {
                black_box(encode());
            } else {
                black_box(collector.snapshot());
            }
        };
        for _ in 0..32 {
            sample();
        }
        let mut times = Vec::with_capacity(n);
        let clock = Clock::start();
        for _ in 0..n {
            let t = Instant::now();
            sample();
            times.push(t.elapsed().as_nanos() as u64);
        }
        let mut row = clock.finish(n);
        row["latency"] = latency(times);
        result[key] = row;
    }
    result
}

pub async fn run(args: &[String]) -> Value {
    let n: usize = args[2].parse().unwrap();
    if args[0] == "read" {
        return read_metrics(args[1].parse().unwrap(), n);
    }
    if args[0] == "record" {
        let runtime = WasmRuntime::new(1).unwrap();
        let worker = args[1] == "worker";
        let result = match args[1].as_str() {
            "reject" => Err(FunctionError::new(Kind::GroupInflight, "")),
            "inline" | "worker" => Ok(FunctionResult::Success(FunctionValue::Null)),
            _ => panic!("unknown recorder path"),
        };
        let record = || benchmark::record(black_box(&runtime), worker, black_box(&result));
        for _ in 0..1024 {
            record();
        }
        let start = Clock::start();
        for _ in 0..n {
            record();
        }
        let hot = start.finish(n);
        verify(
            &runtime.metrics(),
            n + 1024,
            worker,
            result.err().map(|e| e.kind),
        );
        return json!({"hot":hot, "after":memory()});
    }
    let backend = args[1].clone();
    let runtime = wasm::runtime(&backend);
    let worker = backend != "wasm-inline";
    let mode = if worker {
        WasmExecution::Worker
    } else {
        WasmExecution::Inline
    };
    let module = runtime
        .load(&std::fs::read(&args[3]).unwrap(), Default::default())
        .unwrap();
    let function = module.function_with_execution("short", mode).unwrap();
    let (host, path, expected) = workload::cases("short").remove(0);
    let input = vec![
        FunctionValue::String(host.into()),
        FunctionValue::String(path),
    ];
    let expected = FunctionResult::Success(FunctionValue::String(expected));
    let rejection = match args[0].as_str() {
        "direct" => None,
        "reject" if backend == "wasm-grouped" => Some(Kind::GroupInflight),
        "reject" => Some(Kind::GlobalConcurrency),
        _ => panic!("invalid probe"),
    };
    let permits = if rejection.is_some() {
        (0..4)
            .map(|_| benchmark::reserve(&runtime))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let row = tokio::spawn(async move {
        let invoke = || async {
            let reply = function.invoke_classified(input.clone()).await;
            if let Some(kind) = rejection {
                assert_eq!(reply.unwrap_err().kind, kind);
            } else {
                assert_eq!(reply.unwrap(), expected);
            }
        };
        for _ in 0..512 {
            invoke().await;
        }
        let mut times = Vec::with_capacity(n);
        let clock = Clock::start();
        for _ in 0..n {
            let t = Instant::now();
            invoke().await;
            times.push(t.elapsed().as_nanos() as u64);
        }
        let mut hot = clock.finish(n);
        hot["latency"] = latency(times);
        json!({"hot":hot, "after":memory()})
    })
    .await
    .unwrap();
    drop(permits);
    verify(&runtime.metrics(), n + 512, worker, rejection);
    row
}
