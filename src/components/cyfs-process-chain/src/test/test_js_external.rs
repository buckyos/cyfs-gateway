use crate::*;
use simplelog::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Once;
use std::time::{SystemTime, UNIX_EPOCH};

const JS_CHECK_HOST_COMMAND: &str = r#"
const host_list = [
    { host: "*.google.com" },
    { host: "*.buckyos.com" },
];

function test_set_coll() {
    let set = new SetCollection();
    let ret = set.insert("google.com");
    console.assert(ret, "Insert google.com failed");
    set.insert("buckyos.com");
    console.assert(set.contains("google.com"), "Set should contain google.com");
    console.assert(set.contains("buckyos.com"), "Set should contain buckyos.com");
    set.remove("google.com");
    console.assert(!set.contains("google.com"), "Set should not contain google.com after removal");
}

function test_map_coll() {
    let map = new MapCollection();
    let ret = map.insert("google.com", "tag1");
    console.assert(ret == null, "MapCollection first insert should return null");
    ret = map.insert("google.com", "tag2");
    console.assert(ret == "tag1", "MapCollection update should return old value");
    console.assert(map.get("google.com") == "tag2", "MapCollection get failed");
}

function test_multi_map_coll() {
    let coll = new MultiMapCollection();
    const ret = coll.insert_many("google.com", ["tag1", "tag2"]);
    console.assert(ret, "MultiMapCollection insert_many failed");
    const set = coll.get_many("google.com");
    console.assert(set.contains("tag1"), "MultiMapCollection missing tag1");
    console.assert(set.contains("tag2"), "MultiMapCollection missing tag2");
}

function check_host(context, host) {
    // Demonstrate collection wrappers in JS external command runtime.
    test_set_coll();
    test_map_coll();
    test_multi_map_coll();

    // Demonstrate context.env() read/write from JS.
    if (context.env().get("test_var") == null) {
        context.env().set("test_var", "test_value");
    }

    for (const item of host_list) {
        if (shExpMatch(host, item.host)) {
            return true;
        }
    }
    return false;
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            call check_host $REQ.host && return --from lib "matched";
            return --from lib "unmatched";
        ]]>
    </block>
</process_chain>
</root>
"#;

const JS_CLASSIFY_HOST_COMMAND: &str = r#"
function classify_host(context, host) {
    const created = context.env().create("js_tmp", "seed", "block");
    console.assert(created === true, "Expected js_tmp to be newly created");
    console.assert(context.env().get("js_tmp", "block") === "seed", "Expected js_tmp get to return seed");

    const prev = context.env().set("js_tmp", "updated", "block");
    console.assert(prev === "seed", "Expected js_tmp set to return previous value");
    console.assert(context.env().get("js_tmp", "block") === "updated", "Expected js_tmp get to return updated");

    const removed = context.env().remove("js_tmp", "block");
    console.assert(removed === "updated", "Expected js_tmp remove to return updated");
    console.assert(context.env().get("js_tmp", "block") == null, "Expected js_tmp to be removed");

    const set = new SetCollection();
    console.assert(set.insert("alpha"), "Expected set insert alpha to succeed");
    console.assert(set.contains("alpha"), "Expected set to contain alpha");
    console.assert(set.remove("alpha"), "Expected set remove alpha to succeed");

    const map = new MapCollection();
    console.assert(map.insert("host", host) == null, "Expected first map insert to return null");
    console.assert(map.contains_key("host"), "Expected map contains_key host");
    console.assert(map.remove("host") === host, "Expected map remove to return host");

    const multi = new MultiMapCollection();
    console.assert(multi.insert("host", host), "Expected multimap insert to succeed");
    console.assert(multi.contains_key("host"), "Expected multimap contains_key host");
    console.assert(multi.contains_value("host", [host]), "Expected multimap contains_value host");
    console.assert(multi.remove("host", host), "Expected multimap remove to succeed");

    if (shExpMatch(host, "*.buckyos.com")) {
        return { state: true, result: "allow" };
    }

    return { state: false, result: "deny" };
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL_RESULT: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            match-result $(call classify_host $REQ.host)
            ok(value)
                return --from lib $(append "ok:" $value);
            err(err_value)
                return --from lib $(append "err:" $err_value);
            end
        ]]>
    </block>
</process_chain>
</root>
"#;

const JS_DESCRIBE_HOST_MAP_COMMAND: &str = r#"
function describe_host(context, host) {
    const payload = new MapCollection();
    console.assert(payload.insert("host", host) == null, "Expected host insert to return null");
    console.assert(
        payload.insert("suffix", shExpMatch(host, "*.buckyos.com") ? "buckyos" : "other") == null,
        "Expected suffix insert to return null"
    );

    return { state: true, result: payload };
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL_MAP_RESULT: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            capture --value payload $(call describe_host $REQ.host);
            return --from lib $(append $payload.host "|" $payload.suffix);
        ]]>
    </block>
</process_chain>
</root>
"#;

const JS_CLASSIFY_HOST_TAGS_COMMAND: &str = r#"
function classify_host_tags(context, host) {
    const tags = new SetCollection();
    console.assert(tags.insert("seen"), "Expected seen tag insert to succeed");

    if (shExpMatch(host, "*.buckyos.com")) {
        console.assert(tags.insert("allow"), "Expected allow tag insert to succeed");
        return { state: true, result: tags };
    }

    console.assert(tags.insert("deny"), "Expected deny tag insert to succeed");
    return { state: false, result: tags };
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL_SET_RESULT: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            match-result $(call classify_host_tags $REQ.host)
            ok(tags)
                match-include $tags "allow" && return --from lib "ok:set";
                return --from lib "ok:missing";
            err(tags)
                match-include $tags "deny" && return --from lib "err:set";
                return --from lib "err:missing";
            end
        ]]>
    </block>
</process_chain>
</root>
"#;

const JS_THROW_HOST_COMMAND: &str = r#"
function explode_host(context, host) {
    throw new Error("explode:" + host);
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL_THROW: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            call explode_host $REQ.host;
            return --from lib "unreachable";
        ]]>
    </block>
</process_chain>
</root>
"#;

const JS_ASSERT_ONLY_COMMAND: &str = r#"
function assert_only(context, host) {
    console.assert(false, "assert:" + host);
    return { state: true, result: "after-assert" };
}
"#;

const PROCESS_CHAIN_JS_EXTERNAL_ASSERT: &str = r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            match-result $(call assert_only $REQ.host)
            ok(value)
                return --from lib $(append "ok:" $value);
            err(err_value)
                return --from lib $(append "err:" $err_value);
            end
        ]]>
    </block>
</process_chain>
</root>
"#;

static LOGGER_INIT: Once = Once::new();

fn init_test_logger() {
    LOGGER_INIT.call_once(|| {
        TermLogger::init(
            LevelFilter::Info,
            Config::default(),
            TerminalMode::Mixed,
            ColorChoice::Auto,
        )
        .unwrap_or_else(|_| {
            let _ = SimpleLogger::init(LevelFilter::Info, Config::default());
        });
    });
}

fn new_test_data_dir(scope: &str) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system time error: {}", e))?
        .as_nanos();
    let pid = std::process::id();
    let data_dir =
        std::env::temp_dir().join(format!("cyfs-process-chain-{}-{}-{}", scope, pid, ts));
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("create test data dir {:?} failed: {}", data_dir, e))?;
    Ok(data_dir)
}

async fn set_req_host(req: &MapCollectionRef, host: &str) -> Result<(), String> {
    req.insert("host", CollectionValue::String(host.to_string()))
        .await?;
    Ok(())
}

#[tokio::test]
async fn test_js_external_command_usage() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external");
    hook_point
        .load_process_chain_lib("js_external_lib", 0, PROCESS_CHAIN_JS_EXTERNAL)
        .await?;

    let data_dir = new_test_data_dir("test-js-external")?;
    let hook_point_env = HookPointEnv::new("test-js-external", data_dir);
    hook_point_env
        .register_js_external_command("check_host", JS_CHECK_HOST_COMMAND.to_owned())
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "www.buckyos.com").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;

    let ret = exec.execute_lib("js_external_lib").await?;
    assert_eq!(ret.value(), "matched");

    set_req_host(&req, "www.example.com").await?;
    let ret = exec.execute_lib("js_external_lib").await?;
    assert_eq!(ret.value(), "unmatched");

    Ok(())
}

#[tokio::test]
async fn test_js_external_command_structured_result_usage() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external_result");
    hook_point
        .load_process_chain_lib(
            "js_external_result_lib",
            0,
            PROCESS_CHAIN_JS_EXTERNAL_RESULT,
        )
        .await?;

    let data_dir = new_test_data_dir("test-js-external-result")?;
    let hook_point_env = HookPointEnv::new("test-js-external-result", data_dir);
    hook_point_env
        .register_js_external_command("classify_host", JS_CLASSIFY_HOST_COMMAND.to_owned())
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "gateway.buckyos.com").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;

    let ret = exec.execute_lib("js_external_result_lib").await?;
    assert_eq!(ret.value(), "ok:allow");

    set_req_host(&req, "gateway.example.net").await?;
    let ret = exec.execute_lib("js_external_result_lib").await?;
    assert_eq!(ret.value(), "err:deny");

    Ok(())
}

#[tokio::test]
async fn test_js_external_command_typed_map_result_usage() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external_map_result");
    hook_point
        .load_process_chain_lib(
            "js_external_map_result_lib",
            0,
            PROCESS_CHAIN_JS_EXTERNAL_MAP_RESULT,
        )
        .await?;

    let data_dir = new_test_data_dir("test-js-external-map-result")?;
    let hook_point_env = HookPointEnv::new("test-js-external-map-result", data_dir);
    hook_point_env
        .register_js_external_command("describe_host", JS_DESCRIBE_HOST_MAP_COMMAND.to_owned())
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "gateway.buckyos.com").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;
    let ret = exec.execute_lib("js_external_map_result_lib").await?;
    assert_eq!(ret.value(), "gateway.buckyos.com|buckyos");

    set_req_host(&req, "gateway.example.net").await?;
    let ret = exec.execute_lib("js_external_map_result_lib").await?;
    assert_eq!(ret.value(), "gateway.example.net|other");

    Ok(())
}

#[tokio::test]
async fn test_js_external_command_typed_set_result_usage() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external_set_result");
    hook_point
        .load_process_chain_lib(
            "js_external_set_result_lib",
            0,
            PROCESS_CHAIN_JS_EXTERNAL_SET_RESULT,
        )
        .await?;

    let data_dir = new_test_data_dir("test-js-external-set-result")?;
    let hook_point_env = HookPointEnv::new("test-js-external-set-result", data_dir);
    hook_point_env
        .register_js_external_command(
            "classify_host_tags",
            JS_CLASSIFY_HOST_TAGS_COMMAND.to_owned(),
        )
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "gateway.buckyos.com").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;
    let ret = exec.execute_lib("js_external_set_result_lib").await?;
    assert_eq!(ret.value(), "ok:set");

    set_req_host(&req, "gateway.example.net").await?;
    let ret = exec.execute_lib("js_external_set_result_lib").await?;
    assert_eq!(ret.value(), "err:set");

    Ok(())
}

#[tokio::test]
async fn test_js_external_command_throw_propagates_runtime_error() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external_throw");
    hook_point
        .load_process_chain_lib("js_external_throw_lib", 0, PROCESS_CHAIN_JS_EXTERNAL_THROW)
        .await?;

    let data_dir = new_test_data_dir("test-js-external-throw")?;
    let hook_point_env = HookPointEnv::new("test-js-external-throw", data_dir);
    hook_point_env
        .register_js_external_command("explode_host", JS_THROW_HOST_COMMAND.to_owned())
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "gateway.example.net").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;
    let err = exec.execute_lib("js_external_throw_lib").await.unwrap_err();
    assert!(
        err.contains("Failed to execute external command")
            && err.contains("explode_host")
            && err.contains("Failed to call function explode_host"),
        "unexpected error: {err}"
    );

    Ok(())
}

#[tokio::test]
async fn test_js_external_console_assert_is_non_fatal() -> Result<(), String> {
    init_test_logger();

    let hook_point = HookPoint::new("test_js_external_console_assert");
    hook_point
        .load_process_chain_lib(
            "js_external_console_assert_lib",
            0,
            PROCESS_CHAIN_JS_EXTERNAL_ASSERT,
        )
        .await?;

    let data_dir = new_test_data_dir("test-js-external-console-assert")?;
    let hook_point_env = HookPointEnv::new("test-js-external-console-assert", data_dir);
    hook_point_env
        .register_js_external_command("assert_only", JS_ASSERT_ONLY_COMMAND.to_owned())
        .await?;

    let req = Arc::new(Box::new(MemoryMapCollection::new()) as Box<dyn MapCollection>);
    set_req_host(&req, "gateway.buckyos.com").await?;
    hook_point_env
        .hook_point_env()
        .create("REQ", CollectionValue::Map(req.clone()))
        .await?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;
    let ret = exec.execute_lib("js_external_console_assert_lib").await?;
    assert_eq!(ret.value(), "ok:after-assert");

    Ok(())
}

async fn js_scope_fixture(
    script: &str,
    source: &str,
) -> Result<(HookPointEnv, ProcessChainLibExecutor), String> {
    let hook = HookPoint::new("js-scope");
    let xml = format!(
        r#"<root><process_chain id="route"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hook.load_process_chain_lib("js", 0, &xml).await?;
    let env = HookPointEnv::new("js-scope", std::env::temp_dir());
    env.register_js_external_command("probe", source.to_owned())
        .await?;
    let exec = env.link_hook_point(&hook).await?.prepare_exec_lib("js")?;
    Ok((env, exec))
}

#[tokio::test]
async fn js_scope_releases_after_success_and_throw() -> Result<(), String> {
    let (_env, exec) = js_scope_fixture(
        r#"call probe $token && return --from lib "ok";"#,
        r#"function probe(ctx, token) {
            if (ctx.env().get("token") !== token) return false;
            if (token === "throw") throw new Error("expected failure");
            return true;
        }"#,
    )
    .await?;
    for token in ["ok", "throw", "again"] {
        let fork = exec.fork();
        let weak = Arc::downgrade(fork.global_env());
        fork.global_env()
            .create("token", CollectionValue::String(token.into()))
            .await?;
        let result = fork.execute_lib().await;
        if token == "throw" {
            assert!(
                result
                    .unwrap_err()
                    .contains("Failed to call function probe")
            );
        } else {
            assert_eq!(result?.value(), "ok");
        }
        assert!(weak.upgrade().is_none(), "JS retained the finished fork");
    }
    Ok(())
}

#[tokio::test]
async fn js_scope_preserves_live_context_and_owned_maps_but_expires_old_fork() -> Result<(), String>
{
    let (_env, exec) = js_scope_fixture(
        r#"call probe "save" $data || reject; call probe "read" $data && return --from lib "ok";"#,
        r#"let saved, savedEnv, savedMap, calls = 0;
        function probe(ctx, action, data) {
            if (action === "save") {
                if (saved) {
                    try { saved.env().get("token"); return false; } catch (_) {}
                    try { savedEnv.get("token"); return false; } catch (_) {}
                    if (savedMap.get("key") !== "value") return false;
                }
                saved = ctx;
                savedEnv = ctx.env();
                savedMap = data;
                calls++;
                data.insert("key", "value");
                return true;
            }
            return saved.env().get("token") === String(calls) &&
                   savedEnv.get("data").get("key") === "value";
        }"#,
    )
    .await?;
    for token in ["1", "2", "3"] {
        let fork = exec.fork();
        fork.global_env()
            .create("token", CollectionValue::String(token.into()))
            .await?;
        let data: MapCollectionRef = Arc::new(Box::new(MemoryMapCollection::new()));
        fork.global_env()
            .create("data", CollectionValue::Map(data.clone()))
            .await?;
        assert_eq!(fork.execute_lib().await?.value(), "ok");
        assert_eq!(data.get("key").await?.unwrap().try_as_str()?, "value");
    }
    Ok(())
}

#[tokio::test]
async fn js_scope_linked_command_survives_registration_owner() -> Result<(), String> {
    let (owner, exec) = js_scope_fixture(
        r#"call probe && return --from lib "ok";"#,
        "let n = 0; function probe(ctx) { return ++n <= 2; }",
    )
    .await?;
    drop(owner);
    for _ in 0..2 {
        assert_eq!(exec.fork().execute_lib().await?.value(), "ok");
    }
    Ok(())
}

#[test]
fn js_worker_leaves_tokio_blocking_pool_available() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    rt.block_on(async {
        let (_owner, _exec) = js_scope_fixture("call probe;", "function probe(ctx) {return true;}")
            .await
            .unwrap();
        // A permanent blocking join on the live JS worker would prevent this
        // independent task from starting until the environment is dropped.
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::task::spawn_blocking(|| ()),
        )
        .await
        .expect("blocking pool occupied by JS executor")
        .unwrap();
    });
}

#[tokio::test]
async fn js_worker_explicit_finalize_stops_linked_commands() -> Result<(), String> {
    let factory = ExternalCommandFactory::new();
    factory
        .register_js_external_command("probe", "function probe(ctx) {return true;}".into())
        .await?;
    let hook = HookPoint::new("js-stop");
    hook.load_process_chain_lib("js", 0, r#"<root><process_chain id="route"><block id="entry">call probe;</block></process_chain></root>"#).await?;
    let env = HookPointEnv::new("js-stop", std::env::temp_dir());
    env.register_external_command("probe", factory.get_command("probe").unwrap())?;
    let exec = env.link_hook_point(&hook).await?.prepare_exec_lib("js")?;
    exec.fork().execute_lib().await?;
    factory.finalize();
    assert!(exec.fork().execute_lib().await.is_err());
    Ok(())
}

#[tokio::test]
async fn js_stats_only_track_selected_executions_and_distinguish_exceptions() -> Result<(), String>
{
    let env = HookPointEnv::new("js-stats", std::env::temp_dir());
    let stats = JsRuntimeStats::default();
    env.register_js_external_command("untracked", "function untracked() {return true;}".into())
        .await?;
    env.register_js_external_command_with_stats(
        "unused",
        "function unused() {}".into(),
        Some(&stats),
    )
    .await?;
    assert!(
        env.register_js_external_command_with_stats("bad", "function {".into(), Some(&stats))
            .await
            .is_err()
    );
    env.register_js_external_command_with_stats(
        "check_js",
        r#"
        function check_js(ctx, token) {
            if (token === "throw") throw new Error("private-error");
            if (token === "getter") return {get state() {throw new Error("private-getter");}};
            if (token === "invalid") return 123;
            return token !== "deny";
        }"#
        .into(),
        Some(&stats),
    )
    .await?;
    let hook = HookPoint::new("js-stats");
    hook.load_process_chain_lib(
        "js",
        0,
        r#"<root><process_chain id="route"><block id="entry"><![CDATA[
        call untracked;
        call check_js $token && return --from lib "ok";
        return --from lib "denied";
    ]]></block></process_chain></root>"#,
    )
    .await?;
    let exec = env.link_hook_point(&hook).await?.prepare_exec_lib("js")?;
    drop(env);
    let before = stats.snapshot();
    assert_eq!(before.commands.len(), 2);
    assert_eq!(before.commands["check_js"].calls, 0);
    for token in [
        "private-input",
        "deny",
        "throw",
        "getter",
        "invalid",
        "again",
    ] {
        let fork = exec.fork();
        fork.global_env()
            .create("token", CollectionValue::String(token.into()))
            .await?;
        let result = fork.execute_lib().await;
        match token {
            "deny" => assert_eq!(result?.value(), "denied"),
            "throw" | "getter" | "invalid" => assert!(result.is_err()),
            _ => assert_eq!(result?.value(), "ok"),
        }
    }
    let after = stats.clone().snapshot();
    assert_eq!(before.generation, after.generation);
    assert_eq!(after.commands["unused"].calls, 0);
    let calls = &after.commands["check_js"];
    assert_eq!(
        (calls.calls, calls.errors, calls.exceptions, calls.panics),
        (6, 3, 2, 0)
    );
    assert!(calls.calls_per_second.is_finite() && calls.calls_per_second > 0.0);
    assert_eq!(calls.queue_wait.buckets.iter().sum::<u64>(), 6);
    assert_eq!(calls.execution.buckets.iter().sum::<u64>(), 6);
    assert!(!serde_json::to_string(&after).unwrap().contains("private-"));
    assert_eq!(stats.snapshot().commands["check_js"].calls, 6);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn js_stats_concurrent_forks_and_snapshots_are_isolated() -> Result<(), String> {
    let stats = JsRuntimeStats::default();
    let other = JsRuntimeStats::default();
    let factory = ExternalCommandFactory::new();
    let src = "function probe(ctx) { return true; }";
    factory
        .register_js_external_command_with_stats("probe", src.into(), Some(&stats))
        .await?;
    let env = HookPointEnv::new("js-stats", std::env::temp_dir());
    env.register_external_command("probe", factory.get_command("probe").unwrap())?;
    let hook = HookPoint::new("js-stats");
    hook.load_process_chain_lib(
        "js",
        0,
        r#"<root><process_chain id="route"><block id="entry"><![CDATA[
        call probe && return --from lib "ok";
    ]]></block></process_chain></root>"#,
    )
    .await?;
    let exec = Arc::new(env.link_hook_point(&hook).await?.prepare_exec_lib("js")?);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let exec = exec.clone();
        let reader = stats.clone();
        tasks.spawn(async move {
            for _ in 0..64 {
                let result = exec.fork().execute_lib().await.unwrap();
                assert_eq!(result.value(), "ok");
                let snap = reader.snapshot();
                let command = &snap.commands["probe"];
                for latency in [&command.execution, &command.queue_wait] {
                    assert_eq!(latency.buckets.iter().sum::<u64>(), command.calls);
                    assert!(latency.total_ns >= latency.max_ns);
                }
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    let snap = stats.snapshot();
    assert_eq!(snap.commands["probe"].calls, 512);
    assert_eq!(snap.commands["probe"].errors, 0);
    assert_ne!(snap.generation, other.snapshot().generation);
    assert!(other.snapshot().commands.is_empty());
    Ok(())
}

#[tokio::test]
async fn js_saved_environment_uses_its_own_scopes_across_blocks() -> Result<(), String> {
    let hook = HookPoint::new("blocks");
    hook.load_process_chain_lib(
        "js",
        0,
        r#"
        <root><process_chain id="route">
            <block id="one"><![CDATA[
                local scratch="first";
                call probe "save" || reject;
                call probe "same" || reject;
            ]]></block>
            <block id="two"><![CDATA[
                local scratch="second";
                local title="shadow";
                call probe "next" || reject;
                return --from lib $scratch;
            ]]></block>
        </process_chain></root>
    "#,
    )
    .await?;
    let env = HookPointEnv::new("blocks", std::env::temp_dir());
    env.register_js_external_command(
        "probe",
        r#"
        let saved, old;
        function probe(ctx, phase) {
            if (phase === "save") {
                saved = ctx; old = ctx.env();
                return old.create("counter", "one", "chain");
            }
            if (phase === "same") {
                return old.get("scratch") === "first" &&
                       old.get("scratch", "block") === "first";
            }
            if (old.get("title") !== "global" || old.get("counter") !== "one" ||
                saved.env().get("title", "global") !== "global" ||
                ctx.env().get("title") !== "shadow" || old.get("scratch") != null) return false;
            for (const op of [
                () => old.get("scratch", "block"),
                () => old.set("scratch", "bad", "block"),
                () => old.remove("scratch", "block"),
                () => old.create("scratch", "bad", "block")
            ]) {
                try { op(); return false; }
                catch (e) { if (!String(e).includes("expired")) throw e; }
            }
            old.set("title", "changed", "global");
            old.set("counter", "two", "chain");
            return ctx.env().get("counter") === "two" &&
                   ctx.env().get("title") === "shadow" &&
                   ctx.env().get("title", "global") === "changed";
        }
    "#
        .into(),
    )
    .await?;
    let template = env.link_hook_point(&hook).await?.prepare_exec_lib("js")?;
    for _ in 0..3 {
        let run = template.fork();
        run.global_env()
            .create("title", CollectionValue::String("global".into()))
            .await?;
        let weak = Arc::downgrade(run.global_env());
        assert_eq!(run.execute_lib().await?.value(), "second");
        assert!(weak.upgrade().is_none());
    }
    Ok(())
}

#[tokio::test]
async fn js_stream_view_releases_the_standalone_process_chain_request() -> Result<(), String> {
    let (_owner, template) = js_scope_fixture(
        r#"call probe $REQ && return --from lib "ok";"#,
        r#"let saved;
           function probe(ctx, req) {
               if (saved) {
                   try { saved.get("source_addr"); return false; }
                   catch(e) { if (!String(e).includes("expired")) throw e; }
               }
               saved = req;
               return req.get("source_addr") === "192.0.2.8:8000";
           }"#,
    )
    .await?;
    for _ in 0..2 {
        let (io, _peer) = tokio::io::duplex(64);
        let view = StreamRequestMap::new(StreamRequest::new(
            Box::new(io),
            "192.0.2.8:8000".parse().unwrap(),
        ));
        let fork = template.fork();
        assert!(view.register(fork.global_env()).await?);
        assert_eq!(fork.execute_lib().await?.value(), "ok");
        drop(view.into_request()?);
    }
    Ok(())
}

#[tokio::test]
async fn js_failed_registration_is_invisible_to_both_collectors_and_keeps_original()
-> Result<(), String> {
    use super::external::AddCommand;
    let factory = ExternalCommandFactory::new();
    let env = HookPointEnv::new("duplicate", std::env::temp_dir());
    let native: ExternalCommandRef = Arc::new(Box::new(AddCommand::new()));
    factory.register("probe", native.clone())?;
    env.register_external_command("probe", native.clone())?;
    let stats = JsRuntimeStats::default();
    let src = "function probe(ctx) { return true; }";
    for error in [
        factory
            .register_js_external_command_with_stats("probe", src.into(), Some(&stats))
            .await
            .unwrap_err(),
        env.register_js_external_command_with_stats("probe", src.into(), Some(&stats))
            .await
            .unwrap_err(),
    ] {
        assert!(error.contains("already exists"), "{error}");
    }
    assert!(stats.snapshot().commands.is_empty());
    assert!(Arc::ptr_eq(&native, &factory.get_command("probe").unwrap()));
    assert!(Arc::ptr_eq(
        &native,
        &env.get_external_command("probe").unwrap()
    ));
    Ok(())
}

#[tokio::test]
async fn js_only_successful_registration_publishes_stats_even_after_retry() -> Result<(), String> {
    let env = HookPointEnv::new("race", std::env::temp_dir());
    let a = JsRuntimeStats::default();
    let b = JsRuntimeStats::default();
    assert!(
        env.register_js_external_command_with_stats("probe", "function invalid(".into(), Some(&a))
            .await
            .is_err()
    );
    assert!(env.get_external_command("probe").is_none());
    assert!(a.snapshot().commands.is_empty());
    let source = "function probe(ctx) { return true; }";
    let (one, two) = tokio::join!(
        env.register_js_external_command_with_stats("probe", source.into(), Some(&a)),
        env.register_js_external_command_with_stats("probe", source.into(), Some(&b)),
    );
    assert_ne!(one.is_ok(), two.is_ok());
    let (winner, loser) = if one.is_ok() { (&a, &b) } else { (&b, &a) };
    assert!(loser.snapshot().commands.is_empty());
    assert_eq!(winner.snapshot().commands["probe"].calls, 0);
    let hook = HookPoint::new("race");
    hook.load_process_chain_lib(
        "lib",
        0,
        r#"<root><process_chain id="main"><block id="b"><![CDATA[
        call probe && return --from lib "ok";
    ]]></block></process_chain></root>"#,
    )
    .await?;
    assert_eq!(
        env.link_hook_point(&hook)
            .await?
            .execute_lib("lib")
            .await?
            .value(),
        "ok"
    );
    assert_eq!(winner.snapshot().commands["probe"].calls, 1);
    Ok(())
}

#[tokio::test]
async fn js_rechecks_an_owned_map_if_the_host_adds_a_request_later() -> Result<(), String> {
    let (_owner, template) = js_scope_fixture(
        r#"call probe $data && return --from lib "ok";"#,
        r#"let saved;
           function probe(ctx, data) {
               if (!saved) { saved = data; return true; }
               try { saved.get("late"); return false; }
               catch (e) { return String(e).includes("expired"); }
           }"#,
    )
    .await?;
    let original = MemoryMapCollection::new_ref();
    for data in [original.clone(), MemoryMapCollection::new_ref()] {
        let run = template.fork();
        run.global_env()
            .create("data", CollectionValue::Map(data))
            .await?;
        assert_eq!(run.execute_lib().await?.value(), "ok");
        let req: MapCollectionRef =
            Arc::new(Box::new(StreamRequestMap::new(StreamRequest::default())));
        original.insert("late", CollectionValue::Map(req)).await?;
    }
    Ok(())
}
