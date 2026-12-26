use std::path::PathBuf;

use cyfs_process_chain::{
    ExecutionLimits,
    FunctionResult::{Error, Success},
    FunctionValue::{self as V, Bool, Int, String as Text},
    HookPoint, HookPointEnv, OrderedStringMap,
};
use cyfs_process_chain_wasm::{
    WasmExecution, WasmLimits, WasmModule, WasmResourceGroup, WasmRuntime,
};

const LIB: &str = include_str!("functions.wat");

fn load(limits: WasmLimits) -> WasmModule {
    WasmRuntime::new(4)
        .unwrap()
        .load(&wat::parse_str(LIB).unwrap(), limits)
        .unwrap()
}

#[test]
fn rejects_incompatible_modules_before_linking() {
    let rt = WasmRuntime::new(1).unwrap();
    assert!(WasmRuntime::new(0).is_err());
    for wat in [
        LIB.replacen("(module", r#"(module (import "host" "log" (func))"#, 1),
        LIB.replacen("(module", "(module (func $init) (start $init)", 1),
        LIB.replace("pc_alloc", "allocate"),
        LIB.replace(
            "memory (export \"memory\") 1",
            "memory (export \"memory\") 70",
        ),
        LIB.replace("(export \"memory\")", "(export \"buffer\")"),
    ] {
        assert!(
            rt.load(&wat::parse_str(wat).unwrap(), WasmLimits::default())
                .is_err()
        );
    }
    assert!(rt.load(&[0x00, 0x61], WasmLimits::default()).is_err());
    let m = load(WasmLimits::default());
    for name in ["missing", "wrong", "pc_alloc"] {
        assert!(m.function(name).is_err());
    }
}

#[tokio::test]
async fn classified_guest_failures_and_timings_across_worker_backends() {
    use cyfs_process_chain::FunctionErrorKind as K;
    for runtime in [
        WasmRuntime::new(4).unwrap(),
        WasmRuntime::with_dedicated_workers(4, 2).unwrap(),
    ] {
        let metrics = runtime.metrics();
        let module = runtime
            .load(
                &wat::parse_str(LIB).unwrap(),
                WasmLimits {
                    memory_bytes: 65536,
                    input_bytes: 32,
                    fuel: 10_000,
                    ..Default::default()
                },
            )
            .unwrap();
        for (name, args, kind) in [
            ("state", vec![Text("x".repeat(64))], K::InvalidInput),
            ("bad_ptr", vec![], K::InvalidOutput),
            ("spin", vec![], K::FuelExhausted),
            ("grow", vec![], K::MemoryLimit),
            ("trap", vec![], K::GuestTrap),
        ] {
            let e = module
                .function(name)
                .unwrap()
                .invoke_classified(args)
                .await
                .unwrap_err();
            assert_eq!(e.kind, kind, "{name}: {e}");
        }
        assert_eq!(
            module
                .function("business")
                .unwrap()
                .invoke(vec![])
                .await
                .unwrap(),
            Error(Text("bad".into()))
        );
        assert_eq!(
            module
                .function_with_execution("state", WasmExecution::Inline)
                .unwrap()
                .invoke(vec![])
                .await
                .unwrap(),
            Success(Int(1))
        );
        drop(module);
        drop(runtime);
        let report = metrics.snapshot();
        assert!(!report.grouped);
        let totals = report.totals;
        assert_eq!(
            (totals.calls, totals.successes, totals.business_errors),
            (7, 1, 1)
        );
        assert_eq!((totals.queued, totals.running, totals.inflight), (0, 0, 0));
        assert_eq!(totals.failures.values().sum::<u64>(), 5);
        assert_eq!(totals.failures["fuel_exhausted"], 1);
        assert_eq!(totals.rejections.values().sum::<u64>(), 0);
        assert_eq!(totals.execution.count, 7);
        assert_eq!(totals.queue_wait.count, 6);
        for timer in [totals.execution, totals.queue_wait] {
            assert!(timer.total_ns >= timer.max_ns && timer.max_ns > 0);
            assert!(timer.buckets.is_sorted());
            assert!(timer.buckets.last().unwrap() <= &timer.count);
        }
    }
}

#[tokio::test]
async fn structured_values_and_outcomes() {
    let module = load(WasmLimits::default());
    let nested = V::Map(OrderedStringMap::from_iter([
        (
            "first".into(),
            V::List(vec![V::Null, Int(i64::MIN), Int(i64::MAX)]),
        ),
        ("tag".into(), Text("中文".into())),
    ]));
    let args = vec![V::Float(2.5), Bool(false), Int(-31), nested];
    assert_eq!(
        module
            .function("echo_args")
            .unwrap()
            .invoke(args.clone())
            .await
            .unwrap(),
        Success(V::List(args))
    );
    assert_eq!(
        module
            .function("business")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap(),
        Error(Text("bad".into()))
    );
    assert_eq!(
        module
            .function("negative")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap(),
        Success(Bool(false))
    );
}

#[tokio::test]
async fn isolated_even_after_traps() {
    for runtime in [
        WasmRuntime::new(4).unwrap(),
        WasmRuntime::with_dedicated_workers(4, 2).unwrap(),
        WasmRuntime::with_resource_groups(
            4,
            2,
            [(
                "plugin".into(),
                WasmResourceGroup {
                    max_inflight: 2,
                    max_running: 1,
                    weight: 1,
                },
            )]
            .into(),
        )
        .unwrap()
        .for_group("plugin")
        .unwrap(),
    ] {
        verify_isolation(runtime).await;
    }
}

async fn verify_isolation(runtime: WasmRuntime) {
    let module = runtime
        .load(
            &wat::parse_str(LIB).unwrap(),
            WasmLimits {
                memory_bytes: 65536,
                fuel: 10000,
                input_bytes: 8,
                ..WasmLimits::default()
            },
        )
        .unwrap();
    drop(runtime);
    let state = module.function("state").unwrap();
    let inline = module
        .function_with_execution("state", WasmExecution::Inline)
        .unwrap();
    for _ in 0..2 {
        assert_eq!(inline.invoke(vec![]).await.unwrap(), Success(Int(1)));
    }
    for name in ["spin", "grow", "bad_ptr", "oversize"] {
        assert!(
            module.function(name).unwrap().invoke(vec![]).await.is_err(),
            "{name}"
        );
        assert_eq!(state.invoke(vec![]).await.unwrap(), Success(Int(1)));
    }
    let (a, b) = tokio::join!(state.invoke(vec![]), state.invoke(vec![]));
    assert_eq!(a.unwrap(), Success(Int(1)));
    assert_eq!(b.unwrap(), Success(Int(1)));
    assert!(state.invoke(vec![Text("12345678".into())]).await.is_err());
    let invalid = LIB.replace("i32.const 1024)", "i32.const -1)");
    let m = WasmRuntime::new(1)
        .unwrap()
        .load(&wat::parse_str(invalid).unwrap(), WasmLimits::default())
        .unwrap();
    assert!(
        m.function("state")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap_err()
            .contains("input range")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grouped_plugins_recover_from_repeated_traps_under_mixed_load() {
    // Six callers share two threads. Each group can run one guest at a time.
    let limits = WasmResourceGroup {
        max_inflight: 3,
        max_running: 1,
        weight: 1,
    };
    let runtime = WasmRuntime::with_resource_groups(
        6,
        2,
        [
            ("noisy".into(), limits),
            (
                "normal".into(),
                WasmResourceGroup {
                    weight: 2,
                    ..limits
                },
            ),
        ]
        .into(),
    )
    .unwrap();
    let wasm = wat::parse_str(LIB).unwrap();
    let mut tasks = tokio::task::JoinSet::new();
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(6));
    for group in ["noisy", "normal"] {
        let module = runtime
            .for_group(group)
            .unwrap()
            .load(
                &wasm,
                WasmLimits {
                    fuel: 10_000,
                    ..WasmLimits::default()
                },
            )
            .unwrap();
        for _ in 0..3 {
            let start = start.clone();
            let state = module.function("state").unwrap();
            let spin = module.function("spin").unwrap();
            tasks.spawn(async move {
                start.wait().await;
                for _ in 0..128 {
                    if group == "noisy" {
                        let error = spin.invoke(vec![]).await.unwrap_err();
                        assert!(error.contains("fuel"), "{error}");
                    }
                    assert_eq!(state.invoke(vec![]).await.unwrap(), Success(Int(1)));
                }
            });
        }
    }
    let metrics = runtime.metrics();
    drop(runtime);
    while let Some(done) = tasks.join_next().await {
        done.unwrap();
    }
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.totals.calls, 1152);
    assert_eq!(snapshot.totals.execution.count, snapshot.totals.calls);
    assert_eq!(snapshot.totals.successes, 768);
    assert_eq!(snapshot.totals.failures["fuel_exhausted"], 384);
    assert_eq!(
        snapshot.groups["normal"].counters.failures["fuel_exhausted"],
        0
    );
    assert_eq!(
        snapshot.groups["noisy"].counters.failures["fuel_exhausted"],
        384
    );
    assert_eq!(snapshot.totals.inflight, 0);
}

async fn chain(body: &str) -> cyfs_process_chain::ProcessChainLibExecutor {
    let m = load(WasmLimits::default());
    let env = HookPointEnv::new("wasm", PathBuf::new());
    for (name, export) in [
        ("serial", "state"),
        ("check_flag", "negative"),
        ("decline", "business"),
        ("args_of", "echo_args"),
    ] {
        env.register_pure_function(name, m.function(export).unwrap())
            .unwrap();
    }
    assert!(
        env.register_pure_function("eq", m.function("state").unwrap())
            .is_err()
    );
    assert!(
        env.register_pure_function("serial", m.function("state").unwrap())
            .is_err()
    );
    let hp = HookPoint::new("wasm");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[
        {body}
    ]]></block></process_chain></root>"#
    );
    hp.load_process_chain_lib("lib", 0, &xml).await.unwrap();
    env.link_hook_point(&hp)
        .await
        .unwrap()
        .prepare_exec_lib("lib")
        .unwrap()
}

#[tokio::test]
async fn direct_call_substitution_and_explicit_call_share_the_adapter() {
    let exec = chain(
        r#"
        local name="v1";
        local x=$(serial);
        eq $x 1 || return --from lib "bad state";
        eq $(call serial) 1 || return --from lib "bad explicit call";
        check_flag && echo "normal result" || return --from lib "false was an error";
        eq $(check_flag) false || return --from lib "wrong bool";
        capture --value data $(args_of $name $(serial) false);
        eq $data[0] "v1" || return --from lib "wrong string";
        eq $data[1] 1 || return --from lib "wrong number";
        eq $data[2] false || return --from lib "wrong type";
        match-result $(call decline)
        err(reason)
            return --from lib $reason;
        end
    "#,
    )
    .await;
    assert_eq!(exec.execute_lib().await.unwrap().value(), "bad");
}

#[tokio::test]
async fn call_budget_is_per_fork() {
    let limits = ExecutionLimits {
        max_function_calls: Some(2),
    };
    let exec = chain("serial; check_flag; serial;")
        .await
        .with_execution_limits(limits);
    let e = exec.execute_lib().await.unwrap_err();
    assert!(e.contains("function call limit"), "{e}");
    let exec = chain("serial; check_flag;")
        .await
        .with_execution_limits(limits);
    for _ in 0..2 {
        exec.fork().execute_lib().await.unwrap();
    }
}
