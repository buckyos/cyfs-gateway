use std::hint::black_box;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cyfs_process_chain::{FunctionResult::Success, FunctionValue as V, PureFunctionRef};
use cyfs_process_chain_wasm::{WasmExecution, WasmLimits, WasmRuntime, benchmark};
use serde_json::{Value, json};
use tokio::sync::Barrier;
use tokio::task::{JoinSet, spawn_blocking};
use wasmparser::{Parser, Payload};

use super::{Clock, latency, memory, workload};

pub fn runtime(backend: &str) -> WasmRuntime {
    match backend {
        "wasm-inline" | "wasm-worker" => WasmRuntime::new(4),
        "wasm-dedicated-2" => WasmRuntime::with_dedicated_workers(4, 2),
        "wasm-dedicated-4" => WasmRuntime::with_dedicated_workers(4, 4),
        "wasm-grouped" => WasmRuntime::with_resource_groups(
            4,
            2,
            [(
                "default".into(),
                cyfs_process_chain_wasm::WasmResourceGroup {
                    max_running: 2,
                    max_inflight: 4,
                    weight: 1,
                },
            )]
            .into(),
        ),
        _ => panic!("unknown Wasm backend {backend}"),
    }
    .unwrap()
}

fn args(case: &str) -> Vec<V> {
    let (host, path, _) = workload::cases(case).remove(0);
    vec![V::String(host.into()), V::String(path)]
}

// Independent paired probes, not an additive profile. Measure from a Tokio task
// just like the chain runner, including the wakeup on the blocking-pool roundtrip.
pub async fn phases(case: &str, n: usize, guest: &str, backend: Option<&str>) -> Value {
    let bytes = std::fs::read(guest).unwrap();
    let initial_pages = Parser::new(0)
        .parse_all(&bytes)
        .find_map(|section| {
            if let Payload::MemorySection(mem) = section.unwrap() {
                Some(mem.into_iter().next().unwrap().unwrap().initial)
            } else {
                None
            }
        })
        .unwrap();
    let runtime = runtime(backend.unwrap_or("wasm-worker"));
    let module = runtime.load(&bytes, Default::default()).unwrap();
    let measure_dispatch = backend.is_some();
    let args = args(case);
    let (_, _, expected) = workload::cases(case).remove(0);
    let mut reply = vec![0x92, 0xc3];
    rmp::encode::write_str(&mut reply, &expected).unwrap();
    let want = Success(V::String(expected));
    let inline = module
        .function_with_execution(workload::export(case), WasmExecution::Inline)
        .unwrap();
    let worker = module.function(workload::export(case)).unwrap();
    let case = case.to_string();
    tokio::spawn(async move {
        let mut result = json!({
            "case":case, "initial_pages":initial_pages,
            "input_bytes":benchmark::encode(&args,65536).unwrap().len(), "output_bytes":reply.len()
        });
        macro_rules! sample {
            ($label:literal, $expr:expr) => {{
                for _ in 0..128 {
                    black_box($expr);
                }
                let mut times = Vec::with_capacity(n);
                let start = Clock::start();
                for _ in 0..n {
                    let t = Instant::now();
                    black_box($expr);
                    times.push(t.elapsed().as_nanos() as u64);
                }
                let mut row = start.finish(n);
                row["latency"] = latency(times);
                result[$label] = row;
            }};
        }
        assert_eq!(benchmark::decode(&reply).unwrap(), want);
        // A wakeup after spawn_blocking can move this task to another thread.
        // Keep all synchronous probes on one allocator/thread before offloading.
        let owner = std::thread::current().id();
        sample!("clock", black_box(1));
        sample!(
            "encode",
            benchmark::encode(black_box(&args), 65536).unwrap()
        );
        sample!("decode", benchmark::decode(black_box(&reply)).unwrap());
        sample!(
            "instance",
            benchmark::instantiate(black_box(&module)).unwrap()
        );
        sample!(
            "inline",
            assert_eq!(inline.invoke(args.clone()).await.unwrap(), want)
        );
        assert_eq!(std::thread::current().id(), owner);
        if measure_dispatch {
            sample!("dispatch", benchmark::offload(&runtime).await.unwrap());
        } else {
            sample!(
                "offload",
                tokio::time::timeout(Duration::from_secs(1), spawn_blocking(|| black_box(1)))
                    .await
                    .unwrap()
                    .unwrap()
            );
        }
        sample!(
            "worker",
            assert_eq!(worker.invoke(args.clone()).await.unwrap(), want)
        );
        result
    })
    .await
    .unwrap()
}

async fn sustained(f: &PureFunctionRef, n: usize) -> Value {
    let mut jobs = JoinSet::new();
    let start = Clock::start();
    for _ in 0..4 {
        let f = f.clone();
        jobs.spawn(async move {
            let args = args("long");
            let expected = Success(V::String("api".into()));
            for _ in 0..n / 4 {
                assert_eq!(f.invoke(args.clone()).await.unwrap(), expected);
            }
        });
    }
    while let Some(ret) = jobs.join_next().await {
        ret.unwrap()
    }
    start.finish(n)
}

async fn burst(f: &PureFunctionRef, waves: usize) -> Value {
    let mut jobs = JoinSet::new();
    let barrier = Arc::new(Barrier::new(32));
    let start = Clock::start();
    for _ in 0..32 {
        let f = f.clone();
        let barrier = barrier.clone();
        jobs.spawn(async move {
            let args = args("long");
            let mut rejected = 0;
            let mut durations = Vec::new();
            let expected = Success(V::String("api".into()));
            for _ in 0..waves {
                barrier.wait().await;
                let t = Instant::now();
                let response = f.invoke(args.clone()).await;
                let elapsed = t.elapsed().as_nanos() as u64;
                match response {
                    Ok(value) => {
                        assert_eq!(value, expected);
                        durations.push(elapsed);
                    }
                    Err(e) if e == "Wasm concurrency limit reached" => rejected += 1,
                    Err(e) => panic!("unexpected burst error {e}"),
                }
            }
            (rejected, durations)
        });
    }
    let mut refused = 0;
    let mut accepted = Vec::new();
    while let Some(ret) = jobs.join_next().await {
        let (rejected, durations) = ret.unwrap();
        refused += rejected;
        accepted.extend(durations);
    }
    assert_eq!(refused + accepted.len(), waves * 32);
    assert!(!accepted.is_empty());
    let mut result = start.finish(waves * 32);
    result["rejected"] = json!(refused);
    result["accepted"] = json!(accepted.len());
    result["accepted_latency"] = latency(accepted);
    result
}

// The main block_on thread submits independent work to the Tokio executor.
// Measure time to first poll, excluding timer resolution and JoinHandle wakeup.
async fn companion_latency(f: &PureFunctionRef, n: usize) -> Value {
    let load = sustained(f, n);
    tokio::pin!(load);
    let mut ticks = tokio::time::interval(Duration::from_millis(1));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut samples = Vec::new();
    loop {
        tokio::select! {
            _ = &mut load => break,
            _ = ticks.tick() => {
                let start = Instant::now();
                samples.push(tokio::spawn(async move { start.elapsed().as_nanos() as u64 }).await.unwrap());
            }
        }
    }
    assert!(!samples.is_empty());
    json!({"count":samples.len(), "latency":latency(samples)})
}

pub async fn stress(guest: &str, n: usize, backend: Option<&str>) -> Value {
    assert!(n >= 1024 && n % 32 == 0);
    let runtime = runtime(backend.unwrap_or("wasm-worker"));
    let module = runtime
        .load(&std::fs::read(guest).unwrap(), WasmLimits::default())
        .unwrap();
    let f = module.function("short").unwrap();
    let wasm = wat::parse_str(include_str!("../../tests/functions.wat")).unwrap();
    let bad = runtime
        .load(
            &wasm,
            WasmLimits {
                memory_bytes: 65536,
                fuel: 10000,
                ..Default::default()
            },
        )
        .unwrap();
    let state = bad.function("state").unwrap();
    let checks = [
        ("spin", "spin: all fuel consumed"),
        ("grow", "grow: growth operation limited"),
        ("bad_ptr", "invalid Wasm output range"),
        ("oversize", "Wasm output exceeds byte limit"),
    ]
    .map(|(name, prefix)| (bad.function(name).unwrap(), prefix));
    sustained(&f, 1024).await;
    let mut checkpoints = vec![memory()];
    let mut batches = Vec::new();
    for _ in 0..8 {
        batches.push(sustained(&f, n / 8).await);
        checkpoints.push(memory());
    }
    let overload = burst(&f, n / 32).await;
    checkpoints.push(memory());
    let rounds = n / 32;
    let mut errors = Vec::new();
    for round in 0..rounds {
        for (func, prefix) in &checks {
            let e = func.invoke(vec![]).await.unwrap_err();
            assert!(e.starts_with(prefix), "{e}");
            if round == 0 {
                errors.push(e);
            }
            // Both a mutable global and a memory byte are incremented by the guest.
            assert_eq!(state.invoke(vec![]).await.unwrap(), Success(V::Int(1)));
        }
    }
    checkpoints.push(memory());
    let recovery = sustained(&f, 1024).await;
    checkpoints.push(memory());
    let mut row = json!({"sustained":batches,"snapshots":checkpoints,"burst":overload,
           "faults_per_kind":rounds,"state_checks":rounds*4,"observed_errors":errors,
           "recovery":recovery});
    if backend.is_some() {
        row["companion"] = companion_latency(&f, n).await;
    }
    row
}
