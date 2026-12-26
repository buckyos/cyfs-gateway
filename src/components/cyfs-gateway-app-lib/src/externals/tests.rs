use super::*;
use cyfs_gateway_lib::create_process_chain_executor;
use serde_json::json;

async fn link(
    registry: &ProcessChainExternalsRef,
    block: &str,
) -> cyfs_process_chain::ProcessChainLibExecutor {
    let chains = serde_json::from_value(json!([{
        "id": "test", "blocks": [{"id": "entry", "block": block}]
    }]))
    .unwrap();
    create_process_chain_executor(&chains, None, None, None, Some(registry.clone()))
        .await
        .unwrap()
        .0
}

#[test]
fn parses_explicit_budget_and_rejects_ambiguous_values() {
    for (config, expected) in [
        (json!({}), None),
        (
            json!({"execution_budget":{"max_function_calls": 0}}),
            Some(0),
        ),
        (
            json!({"execution_budget":{"max_function_calls": 200}}),
            Some(200),
        ),
        (
            json!({"execution_budget":{"max_function_calls": "unlimited"}}),
            None,
        ),
    ] {
        assert_eq!(
            execution_limits(&config).unwrap().max_function_calls,
            expected
        );
    }
    for bad in [
        json!(-1),
        json!(null),
        json!("17"),
        json!(1.1),
        json!(4294967296u64),
    ] {
        assert!(execution_limits(&json!({"execution_budget":{"max_function_calls":bad}})).is_err());
    }
    assert!(execution_limits(&json!({"execution_budget":{"max_function_call": 10}})).is_err());
}

#[tokio::test]
async fn js_only_uses_the_shared_builder_even_without_wasm() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("tag.js"),
        r#"function tag(ctx) { return { state: true, result: "from-js" }; }"#,
    )
    .unwrap();
    let registry = build_externals_from_raw_config(
        dir.path(),
        &json!({
            "js_externals": {"tag": "./tag.js"},
            "execution_budget": {"max_function_calls": 0}
        }),
    )
    .await
    .unwrap();
    let exec = link(&registry, "return --from lib $(call tag);").await;
    drop(registry);
    assert_eq!(exec.execute_lib().await.unwrap().value(), "from-js");
}

#[cfg(feature = "wasm")]
#[tokio::test]
async fn mixed_registry_shares_budget_between_wasm_aliases_but_not_js() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = wat::parse_str(
        r#"(module
        (memory (export "memory") 1)
        (data (i32.const 0) "\92\c3\a2ok")
        (func (export "pc_alloc") (param i32) (result i32) i32.const 64)
        (func (export "check") (param i32 i32) (result i64) i64.const 5)
    )"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("lib.wasm"), bytes).unwrap();
    std::fs::write(
        dir.path().join("label.js"),
        r#"function label(ctx, value) { return { state: true, result: "js-" + value }; }"#,
    )
    .unwrap();
    let mut raw = json!({
        "js_externals": {"label": "label.js"},
        "function_concurrency": 2,
        "function_worker_threads": 1,
        "function_resource_groups": {"app": {"max_inflight": 1, "max_running": 1, "weight": 2}},
        "function_modules": {"lib": {"type":"wasm", "abi":"pc-v1", "file":"lib.wasm","resource_group":"app"}},
        "functions": {
            "check_a": {"module":"lib", "export":"check"},
            "check_b": {"module":"lib", "export":"check", "execution":"inline"}
        },
        "execution_budget": {"max_function_calls": 2}
    });
    let registry = build_externals_from_raw_config(dir.path(), &raw)
        .await
        .unwrap();
    let exec = link(
        &registry,
        "check_a; return --from lib $(call label $(check_b));",
    )
    .await;
    for _ in 0..2 {
        assert_eq!(exec.fork().execute_lib().await.unwrap().value(), "js-ok");
    }
    let err = link(&registry, "check_a; check_b; check_a;")
        .await
        .execute_lib()
        .await
        .unwrap_err();
    assert!(err.contains("function call limit (2)"), "{err}");
    drop(registry);
    raw["execution_budget"]["max_function_calls"] = json!("unlimited");
    raw.as_object_mut()
        .unwrap()
        .remove("function_worker_threads");
    let unlimited = build_externals_from_raw_config(dir.path(), &raw)
        .await
        .unwrap();
    assert_eq!(unlimited.execution_limits().max_function_calls, None);
    let auto = link(&unlimited, "return --from lib $(check_a);").await;
    assert_eq!(auto.execute_lib().await.unwrap().value(), "ok");
    // Failure in the last source must not touch a previously linked configuration.
    raw["js_externals"]["label"] = json!("missing.js");
    assert!(
        build_externals_from_raw_config(dir.path(), &raw)
            .await
            .is_err()
    );
    assert_eq!(exec.execute_lib().await.unwrap().value(), "js-ok");
}

#[tokio::test]
async fn no_configuration_registers_nothing() {
    let (manager, metrics) = build_externals_with_metrics(Path::new("."), &json!({}))
        .await
        .unwrap();
    assert_eq!(metrics.snapshot(), json!({"version": 1, "wasm": null}));
    assert!(manager.get_external_commands().is_empty());
    assert_eq!(manager.execution_limits().max_function_calls, None);
}

#[cfg(feature = "wasm")]
#[tokio::test]
async fn typed_failure_survives_nested_commands_and_is_local_to_a_fork() {
    use cyfs_process_chain::FunctionErrorKind;
    let dir = tempfile::tempdir().unwrap();
    let wasm = wat::parse_str(include_str!(
        "../../../cyfs-process-chain-wasm/tests/functions.wat"
    ))
    .unwrap();
    std::fs::write(dir.path().join("test.wasm"), wasm).unwrap();
    let mut raw = json!({
        "function_modules": {"guest": {"type":"wasm", "abi":"pc-v1", "file":"test.wasm"}},
        "functions": {"fail_guest":{"module":"guest","export":"spin"},
                      "bad_rule":{"module":"guest","export":"business"}},
    });
    let (registry, metrics) = build_externals_with_metrics(dir.path(), &raw)
        .await
        .unwrap();
    let trap = link(&registry, "eq $(call fail_guest) true;").await;
    let err = trap.fork().execute_lib_classified().await.unwrap_err();
    assert_eq!(err.function_kind, Some(FunctionErrorKind::FuelExhausted));
    assert!(err.message.contains("fuel"));
    assert_eq!(trap.context().budget().remaining_function_calls(), Some(16));
    let business = link(&registry, "bad_rule || return --from lib handled;").await;
    assert_eq!(
        business.execute_lib_classified().await.unwrap().value(),
        "handled"
    );
    assert_eq!(metrics.snapshot()["wasm"]["totals"]["business_errors"], 1);
    raw["execution_budget"] = json!({"max_function_calls": 0});
    let (registry, limited) = build_externals_with_metrics(dir.path(), &raw)
        .await
        .unwrap();
    let err = link(&registry, "fail_guest;")
        .await
        .execute_lib_classified()
        .await
        .unwrap_err();
    assert_eq!(err.function_kind, Some(FunctionErrorKind::CallBudget));
    assert_eq!(limited.snapshot()["wasm"]["totals"]["calls"], 0);
}

#[cfg(not(feature = "wasm"))]
#[tokio::test]
async fn disabled_feature_reports_unsupported_configuration() {
    let err = build_externals_from_raw_config(
        Path::new("."),
        &json!({
            "function_modules": {"lib": {"type": "wasm"}}
        }),
    )
    .await
    .err()
    .expect("disabled Wasm must reject function configuration");
    assert!(err.to_string().contains("--features wasm"));
    let err =
        build_externals_from_raw_config(Path::new("."), &json!({"function_worker_threads": 1}))
            .await
            .err()
            .unwrap();
    assert!(err.to_string().contains("--features wasm"));
    let err =
        build_externals_from_raw_config(Path::new("."), &json!({"function_resource_groups": {}}))
            .await
            .err()
            .unwrap();
    assert!(err.to_string().contains("--features wasm"));
}

#[cfg(feature = "wasm")]
#[tokio::test]
async fn rejects_invalid_resource_groups_before_publishing_commands() {
    let module = json!({"type":"wasm","abi":"pc-v1","file":"missing.wasm","resource_group":"app"});
    let mut raw = json!({
        "function_concurrency": 3,
        "function_modules": {"lib": module},
        "functions": {"my_fn": {"module": "lib", "export": "f"}}
    });
    let build = |config: Value| async move {
        build_externals_from_raw_config(Path::new("."), &config)
            .await
            .err()
            .expect("invalid group must not load")
            .to_string()
    };
    for groups in [
        json!(null),
        json!({"app": [1, 1]}),
        json!({" ": {"max_inflight":1, "max_running":1}}),
        json!({"app": {"max_inflight":0, "max_running":1}}),
        json!({"app": {"max_inflight":4, "max_running":1}}),
        json!({"app": {"max_inflight":2, "max_running":0}}),
        json!({"app": {"max_inflight":2, "max_running":3}}),
        json!({"app": {"max_inflight":2, "max_running":1, "weight":0}}),
        json!({"app": {"max_inflight":2, "max_running":1, "weight":65536}}),
        json!({"app": {"max_inflight":2, "max_running":1, "weights":1}}),
        json!({"app": {"max_inflight":2}}),
    ] {
        raw["function_resource_groups"] = groups;
        let err = build(raw.clone()).await;
        assert!(err.contains("function_resource_groups"), "{err}");
    }
    for groups in [
        json!({}),
        json!({"other":{"max_inflight": 2, "max_running": 1}}),
    ] {
        raw["function_resource_groups"] = groups;
        let err = build(raw.clone()).await;
        assert!(
            err.contains("function_modules.lib.resource_group") && err.contains("app"),
            "{err}"
        );
    }
    raw["function_modules"]["lib"]["resource_group"] = Value::Null;
    assert!(build(raw).await.contains("function_modules"));
}

#[cfg(feature = "wasm")]
#[tokio::test]
async fn rejects_invalid_configs_and_command_collisions() {
    let dir = tempfile::tempdir().unwrap();
    let wasm = wat::parse_str(
        r#"(module
        (memory (export "memory") 1)
        (func (export "pc_alloc") (param i32) (result i32) i32.const 64)
        (func (export "f") (param i32 i32) (result i64) i64.const 0)
    )"#,
    )
    .unwrap();
    std::fs::write(dir.path().join("lib.wasm"), wasm).unwrap();
    let config = json!({
        "function_modules":{"lib":{"type":"wasm","abi":"pc-v1","file":"lib.wasm"}},
        "functions":{"my_fn":{"module":"lib","export":"f","execution":"inline"}}
    });
    let manager = build_externals_from_raw_config(dir.path(), &config)
        .await
        .unwrap();
    assert_eq!(manager.execution_limits().max_function_calls, Some(16));
    for threads in [json!(0), json!(5), json!(-1), json!("1"), json!(null)] {
        let mut bad = config.clone();
        bad["function_worker_threads"] = threads;
        let err = build_externals_from_raw_config(dir.path(), &bad)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("function_worker_threads"), "{err}");
    }
    for (path, value) in [
        ("/function_modules/lib/abi", json!("pc-v2")),
        ("/function_modules/lib/file", json!("absent")),
        ("/function_modules/lib/type", json!("unknown")),
        ("/functions/my_fn/module", json!("missing")),
        ("/functions/my_fn/export", json!("unlisted")),
        ("/functions/my_fn/execution", json!("invalid")),
        ("/functions", json!({"eq":{"module":"lib","export":"f"}})),
        (
            "/functions",
            json!({"forward":{"module":"lib","export":"f"}}),
        ),
    ] {
        let mut bad = config.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            build_externals_from_raw_config(dir.path(), &bad)
                .await
                .is_err(),
            "{path}"
        );
    }
    let mut bad = config;
    bad["js_externals"] = json!({"my_fn":"also.js"});
    let err = build_externals_from_raw_config(dir.path(), &bad)
        .await
        .err()
        .expect("duplicate JS and Wasm name");
    assert!(
        err.to_string()
            .contains("command name already in use by js_externals")
    );
    assert_eq!(manager.get_external_commands().len(), 1);
}
