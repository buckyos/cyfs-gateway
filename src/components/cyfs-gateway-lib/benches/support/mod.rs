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
        ("TARGET", "tcp:///127.0.0.1:31000"),
    ] {
        env.hook_point_env()
            .create(key, CollectionValue::String(value.into()))
            .await
            .unwrap();
    }
    env
}

// Exercise the actual linker and command registry. Only return the forwarding
// decision, never open a socket. Check the control action before measuring.
pub async fn link(env: &HookPointEnv, script: &str, expected: &str) -> ProcessChainLibExecutor {
    let hook = HookPoint::new("bench");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hook.load_process_chain_lib("routes", 0, &xml)
        .await
        .unwrap();
    let linked = env.link_hook_point(&hook).await.unwrap();
    let exec = linked.prepare_exec_lib("routes").unwrap();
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

pub const SINGLE: &str = r#"forward "tcp:///127.0.0.1:31000";"#;
pub const DECISION: &str = r#"forward "tcp:///127.0.0.1:31000""#;
pub const ROUTE: &str = r#"
    match-host $HOST "{service}-{env}.example.com" || return --from lib "host miss";
    match-path $PATH "/api/{node}/{plane}/**" || return --from lib "path miss";
    forward "tcp:///127.0.0.1:31000";
"#;
