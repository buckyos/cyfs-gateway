use cyfs_gateway_lib::Forward;
use cyfs_process_chain::{CollectionValue, HookPoint, HookPointEnv, ProcessChainLibExecutor};
use std::sync::Arc;

pub async fn environment(dir: &tempfile::TempDir) -> HookPointEnv {
    let env = HookPointEnv::new("bench", dir.path().to_owned());
    env.register_external_command("forward", Arc::new(Box::new(Forward::new())))
        .unwrap();
    for (key, value) in [
        ("PATH", "/api/node1/admin/dir/file"),
        ("HOST", "api-prod.Example.com"),
        ("PATTERN", "/api/{node}/{plane}/**"),
        ("FIELD", "host"),
        ("TARGET", "tcp:///127.0.0.1:31000"),
    ] {
        env.hook_point_env()
            .create(key, CollectionValue::String(value.into()))
            .await
            .unwrap();
    }
    let req = cyfs_process_chain::MemoryMapCollection::new_ref();
    let meta = cyfs_process_chain::MemoryMapCollection::new_ref();
    let host = CollectionValue::String("api-prod.Example.com".into());
    meta.insert("host", host.clone()).await.unwrap();
    req.insert("host", host).await.unwrap();
    req.insert("meta", CollectionValue::Map(meta))
        .await
        .unwrap();
    req.insert(
        "path",
        CollectionValue::String("/api/node1/admin/dir/file".into()),
    )
    .await
    .unwrap();
    env.hook_point_env()
        .create("REQ", CollectionValue::Map(req))
        .await
        .unwrap();
    env
}

// Exercise the actual linker and command registry. Only return the forwarding
// decision, never open a socket. Check the control action before measuring.
pub async fn link(env: &HookPointEnv, script: &str, expected: &str) -> ProcessChainLibExecutor {
    let exec = prepare(env, script).await;
    let result = exec.fork().execute_lib().await.unwrap();
    assert!(
        result
            .as_control()
            .is_some_and(|cmd| cmd.is_return_from_lib()),
        "{script}: {result:?}"
    );
    assert_eq!(result.value_ref().as_str(), Some(expected), "{script}");
    exec
}

async fn prepare(env: &HookPointEnv, script: &str) -> ProcessChainLibExecutor {
    let hook = HookPoint::new("bench");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hook.load_process_chain_lib("routes", 0, &xml)
        .await
        .unwrap();
    let linked = env.link_hook_point(&hook).await.unwrap();
    linked.prepare_exec_lib("routes").unwrap()
}

// Include negative controls: dynamic arguments and mutable state cannot be folded.
pub async fn dispatch_cases(env: &HookPointEnv) -> Vec<(&'static str, ProcessChainLibExecutor)> {
    let mut cases = Vec::new();
    for (name, script, expected) in [
        ("dispatch_return", r#"return --from lib "hit";"#, "hit"),
        (
            "dispatch_dynamic_return",
            "return --from lib $HOST;",
            "api-prod.Example.com",
        ),
        ("dispatch_root_missing", "return --from lib $ABSENT;", ""),
        (
            "dispatch_root_route",
            r#"match-host $HOST "{service}-{env}.example.com" || reject; match-path $PATH "/api/{node}/{plane}/**" || reject; return --from lib $HOST;"#,
            "api-prod.Example.com",
        ),
        (
            "dispatch_dot",
            "return --from lib $REQ.host;",
            "api-prod.Example.com",
        ),
        (
            "dispatch_dot_deep",
            "return --from lib $REQ.meta.host;",
            "api-prod.Example.com",
        ),
        (
            "dispatch_dot_missing",
            "return --from lib $REQ.meta.absent;",
            "",
        ),
        (
            "dispatch_dot_dynamic",
            "return --from lib $REQ[$FIELD];",
            "api-prod.Example.com",
        ),
        (
            "dispatch_dot_route",
            r#"match-host $REQ.host "{service}-{env}.example.com" || reject; match-path $REQ.path "/api/{node}/{plane}/**" || reject; return --from lib $REQ.meta.host;"#,
            "api-prod.Example.com",
        ),
        ("dispatch_forward", SINGLE, DECISION),
        (
            "dispatch_call",
            r#"call forward "tcp:///127.0.0.1:31000,weight=4";"#,
            DECISION,
        ),
        ("dispatch_dynamic_forward", "forward $TARGET;", DECISION),
        ("dispatch_route", ROUTE, DECISION),
    ] {
        cases.push((name, link(env, script, expected).await));
    }
    for (name, line) in [
        ("dispatch_eq8", "eq 1 1;"),
        ("dispatch_ne8", r#"ne --loose 1 "2";"#),
        ("dispatch_oneof8", r#"oneof --ignore-case "b" "a" "B";"#),
        (
            "dispatch_dynamic_eq8",
            r#"eq $HOST "api-prod.Example.com";"#,
        ),
    ] {
        let script = format!("{line}\n").repeat(8) + r#"return --from lib "hit";"#;
        cases.push((name, link(env, &script, "hit").await));
    }
    let action = prepare(env, "accept;").await;
    let result = action.fork().execute_lib().await.unwrap();
    assert!(result.as_control().unwrap().is_exit());
    assert_eq!(result.value_ref().as_str(), Some("accept"));
    cases.push(("dispatch_accept", action));
    cases
}

pub const SINGLE: &str = r#"forward "tcp:///127.0.0.1:31000";"#;
pub const DECISION: &str = r#"forward "tcp:///127.0.0.1:31000""#;
pub const ROUTE: &str = r#"
    match-host $HOST "{service}-{env}.example.com" || return --from lib "host miss";
    match-path $PATH "/api/{node}/{plane}/**" || return --from lib "path miss";
    forward "tcp:///127.0.0.1:31000";
"#;
