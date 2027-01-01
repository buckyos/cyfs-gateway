//! Shared regression vectors: also run this file against the main branch.
//! Keep the public entry points independent of the optimized dispatch internals.
use std::sync::Arc;

use cyfs_gateway_lib::{Forward, JsonMap};
use cyfs_process_chain::*;

#[tokio::test]
async fn manual_block_chain_and_linked_hook_observe_the_same_mutations() -> Result<(), String> {
    const LINE: &str = "return --from lib $REQ.value;";
    let env = HookPointEnv::new("test", std::env::temp_dir());
    let hook = HookPoint::new("hook");
    hook.load_process_chain_lib(
        "routes", 0,
        &format!(r#"<root><process_chain id="main"><block id="entry">{LINE}</block></process_chain></root>"#),
    ).await?;
    let linked = env.link_hook_point(&hook).await?;
    assert!(
        linked
            .prepare_exec_lib("absent")
            .err()
            .unwrap()
            .contains("absent")
    );
    let executor = linked.prepare_exec_lib("routes")?;
    let parser = Arc::new(ParserContext::new());
    let parse = || BlockParser::new("entry").parse(LINE);
    let mut block = parse()?;
    BlockCommandLinker::new(parser.clone(), COMMAND_PARSER_FACTORY.clone())
        .link(&mut block)
        .await?;
    let mut chain = ProcessChain::new("other".to_string(), 0);
    chain.add_block(parse()?)?;
    chain.link(&parser).await?;
    let lib = linked.process_chain_manager().get_lib("routes").unwrap();
    let manager = ProcessChainLinkedManager::new_with_libs(vec![lib.clone()]);
    assert!(Arc::ptr_eq(&lib, &manager.get_lib("routes").unwrap()));
    let context = Context::new(
        Arc::new(manager),
        Arc::new(Env::new(EnvLevel::Global, None)),
        Arc::new(GotoCounter::new()),
        CommandPipe::default(),
    );
    let req = MemoryMapCollection::new_ref();
    {
        context
            .global_env()
            .create("REQ", CollectionValue::Map(req.clone()))
            .await?;
    }
    for expected in [
        CollectionValue::Bool(false),
        CollectionValue::Null,
        CollectionValue::String("changed".into()),
    ] {
        req.insert("value", expected.clone()).await?;
        for variant in [&block, chain.get_block("entry").unwrap()] {
            let result = BlockExecuter::new("entry")
                .execute_block(variant, &context)
                .await?;
            assert_eq!(result.value_ref(), &expected);
            assert!(result.as_control().unwrap().is_return_from_lib());
        }
        let fresh = executor.fork();
        fresh
            .global_env()
            .create("REQ", CollectionValue::Map(req.clone()))
            .await?;
        let result = fresh.execute_lib().await?;
        assert_eq!(result.value_ref(), &expected);
        assert!(result.as_control().unwrap().is_return_from_lib());
    }
    Ok(())
}

#[tokio::test]
async fn aliases_report_missing_values_and_normalized_roots_are_live() -> Result<(), String> {
    let map = MemoryMapCollection::new_ref();
    let mut visitor = VariableVisitorWrapperForMapCollection::new(map.clone());
    visitor.add_variable("dest", "host", true);
    assert!(visitor.get("dest").await.unwrap_err().contains("dest"));
    map.insert("host", CollectionValue::String("first".into()))
        .await?;
    assert_eq!(visitor.get("dest").await?.as_str(), Some("first"));
    assert!(visitor.set("dest", CollectionValue::Null).await.is_err());
    let context = Context::new(
        Arc::new(ProcessChainLinkedManager::new()),
        Arc::new(Env::new(EnvLevel::Global, None)),
        Arc::new(GotoCounter::new()),
        CommandPipe::default(),
    );
    context
        .global_env()
        .create(
            "dest",
            CollectionValue::Visitor(Arc::new(Box::new(visitor))),
        )
        .await?;
    for value in ["second", "第三"] {
        map.insert("host", CollectionValue::String(value.into()))
            .await?;
        for key in ["dest", "(dest)", " dest "] {
            let got = CommandArgEvaluator::evaluate(&CommandArg::Var(key.into()), &context).await?;
            assert_eq!(got.as_str(), Some(value), "{key}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn failed_argument_must_not_dispatch_or_poison_next_fork() -> Result<(), String> {
    let env = HookPointEnv::new("test", std::env::temp_dir());
    env.set_missing_var_policy(MissingVarPolicy::Strict);
    let forward = Forward::new();
    assert!(
        forward
            .help("forward", CommandHelpType::Long)
            .contains("forward")
    );
    env.register_external_command("forward", Arc::new(Box::new(forward)))?;
    let hook = HookPoint::new("hook");
    hook.load_process_chain_lib("routes", 0,
        r#"<root><process_chain id="main"><block id="entry">forward $target;</block></process_chain></root>"#).await?;
    let exec = env
        .link_hook_point(&hook)
        .await?
        .prepare_exec_lib("routes")?;
    let error = exec.fork().execute_lib().await.unwrap_err();
    assert!(
        error.contains("target") && error.contains("evaluate command arguments"),
        "{error}"
    );
    let next = exec.fork();
    next.global_env()
        .create(
            "target",
            CollectionValue::String("tcp:///127.0.0.1:1234".into()),
        )
        .await?;
    assert_eq!(
        next.execute_lib().await?.value_ref().as_str(),
        Some(r#"forward "tcp:///127.0.0.1:1234""#)
    );
    Ok(())
}

#[tokio::test]
async fn json_map_rejects_non_objects_and_recovers_after_io_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("routes.json");
    let source = path.to_str().unwrap();
    for read_only in [false, true] {
        std::fs::write(&path, "[]").unwrap();
        assert!(JsonMap::open(source, read_only).await.is_err());
        std::fs::write(&path, [0xff]).unwrap();
        assert!(JsonMap::open(source, read_only).await.is_err());
        std::fs::write(&path, r#"{"target":"ok"}"#).unwrap();
        let map = JsonMap::open(source, read_only).await.unwrap();
        assert_eq!(
            map.get("target").await.unwrap().unwrap().as_str(),
            Some("ok")
        );
    }
}

#[tokio::test]
async fn probe_read_error_is_not_a_clean_end_of_stream() {
    // A real write-only file implements AsyncRead but the OS rejects reads.
    let dir = tempfile::tempdir().unwrap();
    let file = tokio::fs::File::create(dir.path().join("write-only"))
        .await
        .unwrap();
    let mut stream: Box<dyn buckyos_kit::AsyncStream> = Box::new(file);
    let err = read_probe(&mut stream, |_| ProbeStatus::<()>::Partial)
        .await
        .unwrap_err();
    assert!(err.contains("Failed to read from stream"), "{err}");
}

#[tokio::test]
async fn constant_return_matches_direct_async_entry() -> Result<(), String> {
    let mut block = BlockParser::new("entry").parse(r#"return --from lib "literal";"#)?;
    BlockCommandLinker::new(
        Arc::new(ParserContext::new()),
        COMMAND_PARSER_FACTORY.clone(),
    )
    .link(&mut block)
    .await?;
    let ctx = Context::new(
        Arc::new(ProcessChainLinkedManager::new()),
        Arc::new(Env::new(EnvLevel::Global, None)),
        Arc::new(GotoCounter::new()),
        CommandPipe::default(),
    );
    let cmd = block.lines[0].statements[0].expressions[0]
        .1
        .as_command()
        .unwrap();
    let direct = cmd.executor.as_ref().unwrap().exec(&ctx).await?;
    let interpreted = BlockExecuter::new("entry")
        .execute_block(&block, &ctx)
        .await?;
    for result in [direct, interpreted] {
        assert!(result.as_control().unwrap().is_return_from_lib());
        assert_eq!(result.value_ref().as_str(), Some("literal"));
    }
    Ok(())
}

struct ReadOnlyProvider;

#[async_trait::async_trait]
impl EnvExternal for ReadOnlyProvider {
    async fn contains(&self, key: &str) -> Result<bool, String> {
        if key == "bad" {
            return Err("lookup failed".into());
        }
        Ok(key == "route")
    }
    async fn get(&self, _: &str) -> Result<Option<CollectionValue>, String> {
        Ok(Some(CollectionValue::String("external".into())))
    }
    async fn set(&self, _: &str, _: CollectionValue) -> Result<Option<CollectionValue>, String> {
        Err("read only".into())
    }
    async fn remove(&self, _: &str) -> Result<Option<CollectionValue>, String> {
        Err("read only".into())
    }
}

#[tokio::test]
async fn external_presence_local_override_and_duplicate_create() -> Result<(), String> {
    // This logger is confined to this integration test executable.
    struct DuplicateLog(std::sync::atomic::AtomicBool);
    impl log::Log for DuplicateLog {
        fn enabled(&self, _: &log::Metadata) -> bool {
            true
        }
        fn log(&self, record: &log::Record) {
            // Older builds log "Replacing" here, despite keeping the first value.
            if record.target().ends_with("chain::env")
                && (record.args().to_string().contains("'route' already exists")
                    || record
                        .args()
                        .to_string()
                        .contains("Replacing existing variable 'route'"))
            {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        fn flush(&self) {}
    }
    static LOG: DuplicateLog = DuplicateLog(std::sync::atomic::AtomicBool::new(false));
    log::set_logger(&LOG).unwrap();
    log::set_max_level(log::LevelFilter::Debug);
    let env = Env::new(EnvLevel::Global, None);
    env.env_external_manager()
        .add_external("routes", Arc::new(Box::new(ReadOnlyProvider)))
        .await?;
    assert!(env.contains("route").await?);
    assert!(!env.contains("other").await?);
    assert!(
        env.contains("bad")
            .await
            .unwrap_err()
            .contains("lookup failed")
    );
    assert_eq!(env.get("route").await?.unwrap().as_str(), Some("external"));
    assert!(env.create("route", CollectionValue::Bool(true)).await?);
    assert!(!env.create("route", CollectionValue::Null).await?);
    assert_eq!(env.get("route").await?, Some(CollectionValue::Bool(true)));
    if log::log_enabled!(log::Level::Debug) {
        assert!(LOG.0.load(std::sync::atomic::Ordering::Relaxed));
    }
    Ok(())
}

#[tokio::test]
async fn js_return_getter_failure_leaves_next_request_usable() -> Result<(), String> {
    let env = HookPointEnv::new("test", std::env::temp_dir());
    env.register_js_external_command(
        "check_getter",
        r#"
        function check_getter(ctx, fail) {
            const env = ctx.env();

            for (const receiver of [null, {}]) {
                try { env.get.call(receiver, "data"); return false; } catch (_) {}
            }
            if (fail === "yes") return {state:true, get result() {throw new Error("bad getter");}};
            return env.get("fail") === "no";
        }
    "#
        .into(),
    )
    .await?;
    let hook = HookPoint::new("check_getter");
    hook.load_process_chain_lib(
        "routes",
        0,
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[
        call check_getter $fail && return --from lib "ok";
        return --from lib "wrong";
    ]]></block></process_chain></root>"#,
    )
    .await?;
    let exec = env
        .link_hook_point(&hook)
        .await?
        .prepare_exec_lib("routes")?;
    for value in ["yes", "no"] {
        let next = exec.fork();
        next.global_env()
            .create("fail", CollectionValue::String(value.into()))
            .await?;
        let result = next.execute_lib().await;
        if value == "yes" {
            let message = result.unwrap_err();
            assert!(message.contains("Failed to get 'result'"), "{message}");
        } else {
            assert_eq!(result?.value_ref().as_str(), Some("ok"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn timer_fork_updates_only_its_configured_global_collection() {
    use cyfs_gateway_lib::{
        CollectionConfig, CollectionType, GlobalCollectionManager, GlobalProcessChains,
        JsExternalsManager, ServerManager, TimerManager, TimerTaskConfig,
    };
    let collections = GlobalCollectionManager::create(vec![CollectionConfig {
        name: "ticks".into(),
        collection_type: CollectionType::MemoryMap,
        file_path: None,
        only_read_file: false,
        data: None,
    }])
    .await
    .unwrap();
    let ticks = collections.get_map("ticks").unwrap();
    let timers = TimerManager::new();
    let manager = Arc::new(ServerManager::new());
    let timer = TimerTaskConfig {
        id:"write".into(),timeout:1,
        process_chains:serde_yaml_ng::from_str("- id: main\n  priority: 1\n  blocks:\n    - id: run\n      block: map-add ticks state ready;\n").unwrap(),
    };
    timers
        .reload(
            &[timer],
            Arc::downgrade(&manager),
            Arc::new(GlobalProcessChains::new()),
            collections,
            Arc::new(JsExternalsManager::new()),
        )
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(value) = ticks.get("state").await.unwrap() {
                assert_eq!(value.as_str(), Some("ready"));
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    timers.stop_all();
}

#[tokio::test]
async fn invoke_literal_and_indirect_targets_preserve_named_arguments() -> Result<(), String> {
    let env = HookPointEnv::new("invoke", std::env::temp_dir());
    for (scope, target) in [
        ("block", "tools:route:work"),
        ("chain", "tools:route"),
        ("lib", "tools"),
    ] {
        let hook = HookPoint::new("invoke");
        hook.load_process_chain_lib(
            "tools",
            0,
            r#"
            <root><process_chain id="route"><block id="work"><![CDATA[
                return --from lib $__args.item;
            ]]></block></process_chain></root>"#,
        )
        .await?;
        hook.load_process_chain_lib(
            "caller",
            0,
            &format!(
                r#"
            <root><process_chain id="start"><block id="entry"><![CDATA[
                local first = $(invoke --{scope} "{target}" --arg item "one");
                local second = $(invoke --{scope} $target --arg item $input);
                return --from lib $(append $first ":" $second);
            ]]></block></process_chain></root>"#
            ),
        )
        .await?;
        let exec = env
            .link_hook_point(&hook)
            .await?
            .prepare_exec_lib("caller")?;
        for (dest, value) in [(target, "two"), ("missing", "not used"), (target, "三")] {
            let next = exec.fork();
            for (name, text) in [("target", dest), ("input", value)] {
                next.global_env()
                    .create(name, CollectionValue::String(text.into()))
                    .await?;
            }
            let result = next.execute_lib().await;
            if dest == target {
                assert_eq!(
                    result?.value_ref().as_str(),
                    Some(format!("one:{value}").as_str()),
                    "{scope}"
                );
            } else {
                let error = result.unwrap_err();
                assert!(error.contains(dest), "{scope}: {error}");
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn directory_service_uses_a_fresh_hook_for_each_request() {
    use cyfs_gateway_lib::{
        CyfsDirServerConfig, CyfsDirServerContext, CyfsDirServerFactory, GlobalCollectionManager,
        GlobalProcessChains, JsExternalsManager, Server, ServerFactory, ServerManager, StreamInfo,
    };
    use http_body_util::{BodyExt, Empty};
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store.json");
    std::fs::write(
        &store,
        serde_json::json!({
            "epoch":1,"stores":[{"store_id":"local","path":"data","device_did":"",
            "capacity":1048576,"used":0,"readonly":false,"enabled":true,"weight":1}]
        })
        .to_string(),
    )
    .unwrap();
    let config: CyfsDirServerConfig = serde_json::from_value(serde_json::json!({
        "id":"dir", "type":"cyfs-dir","named_store_config_path":store,
        "scan_interval_secs":0,
        "hook_point":[{"id":"main","priority":1,"blocks":[{"id":"entry",
            "block":"eq $REQ.method GET && reject; drop;"}]}]
    }))
    .unwrap();
    let manager = Arc::new(ServerManager::new());
    let context = CyfsDirServerContext::new(
        Arc::downgrade(&manager),
        Arc::new(GlobalProcessChains::new()),
        Arc::new(JsExternalsManager::new()),
        GlobalCollectionManager::new(),
    );
    let mut services = CyfsDirServerFactory::new()
        .create(Arc::new(config), Some(Arc::new(context)))
        .await
        .unwrap();
    let Server::Http(server) = services.pop().unwrap() else {
        panic!("expected HTTP service")
    };
    for (method, status) in [("GET", 403), ("POST", 200), ("GET", 403)] {
        let req = http::Request::builder()
            .method(method)
            .uri("/probe")
            .header("host", "route.test")
            .body(Empty::new().map_err(|e| match e {}).boxed())
            .unwrap();
        let response = server
            .serve_request(req, StreamInfo::default())
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
}

// A single linked handler serves all these requests. Exercise the isolated
// block locals and the distinct post-hook environment in the same response.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_host_captures_and_post_hook_stay_with_the_request() {
    use cyfs_gateway_lib::{
        HttpServer, ProcessChainConfigs, ProcessChainHttpServer, ServerManager, StreamInfo,
        TunnelManager,
    };
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;

    let chains = |script: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        {script}\n"
        )).unwrap()
    };
    let manager = Arc::new(ServerManager::new());
    let server = ProcessChainHttpServer::builder()
        .id("concurrent_hosts")
        .version("HTTP/1.1")
        .hook_point(chains(concat!(
            r#"match-host --capture-named h $REQ.host "{service}-{env}.example.com" || reject; "#,
            r#"match-path --capture-named p $REQ.path "/api/{node}/{plane}/**" || reject; "#,
            r#"local dest="redirect https://${REQ_host}/${h.service}/${h.env}/${p.node}/${p.plane}"; "#,
            r#"return --from lib $dest;"#
        )))
        .post_hook_point(chains("map-add RESP x-destination-port $REQ_target_port;"))
        .server_mgr(Arc::downgrade(&manager))
        .tunnel_manager(TunnelManager::new())
        .build().await.unwrap();
    let server = Arc::new(server);
    let mut jobs = tokio::task::JoinSet::new();
    let barrier = Arc::new(tokio::sync::Barrier::new(16));
    for client in 0..16 {
        let server = server.clone();
        let barrier = barrier.clone();
        jobs.spawn(async move {
            barrier.wait().await;
            for index in 0..64 {
                let id = client * 64 + index;
                let host = format!("s{id}-e{id}.example.com");
                let req = http::Request::builder()
                    .uri(format!("/api/n{id}/p{id}/data"))
                    .header("host", &host)
                    .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
                    .unwrap();
                let port = 20000 + id;
                let info = StreamInfo {
                    dst_addr: Some(format!("127.0.0.1:{port}")),
                    ..Default::default()
                };
                let response = server.serve_request(req, info).await.unwrap();
                assert_eq!(response.status(), 302);
                assert_eq!(
                    response.headers()["location"].to_str().unwrap(),
                    format!("https://{host}/s{id}/e{id}/n{id}/p{id}")
                );
                assert_eq!(
                    response.headers()["x-destination-port"].to_str().unwrap(),
                    port.to_string()
                );
            }
        });
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
}

// Kept on the public API so the pre-optimization main branch is an
// independent oracle for both implicit and explicit scope selection.
#[tokio::test]
async fn js_handles_keep_live_global_and_chain_bindings_across_blocks() -> Result<(), String> {
    let env = HookPointEnv::new("scopes", std::env::temp_dir());
    env.register_js_external_command(
        "saved_scope",
        r#"
        let saved, old;
        function saved_scope(ctx, phase, expected) {
            if (phase === "save") {
                saved = ctx;
                old = ctx.env();
                return old.create("name", expected, "chain");
            }
            if (old.get("title") !== expected || old.get("name", "chain") !== expected ||
                old.get("extra", "global") !== expected ||
                saved.env().get("title", "global") !== expected ||
                ctx.env().get("title", "block") !== "local") return false;
            old.set("title", expected + "-updated", "global");
            return ctx.env().get("title", "global") === expected + "-updated";
        }
    "#
        .into(),
    )
    .await?;
    let hook = HookPoint::new("scopes");
    hook.load_process_chain_lib(
        "lib",
        0,
        r#"
        <root><process_chain id="main">
            <block id="save"><![CDATA[
                call saved_scope "save" $title || reject;
            ]]></block>
            <block id="read"><![CDATA[
                local title="local";
                call saved_scope "read" $extra || reject;
                return --from lib $title;
            ]]></block>
        </process_chain></root>
    "#,
    )
    .await?;
    let template = env.link_hook_point(&hook).await?.prepare_exec_lib("lib")?;
    for value in ["first", "second", "测试"] {
        let fork = template.fork();
        for key in ["title", "extra"] {
            fork.global_env()
                .create(key, CollectionValue::String(value.into()))
                .await?;
        }
        let global = fork.global_env().clone();
        assert_eq!(fork.execute_lib().await?.value(), "local");
        assert_eq!(
            global.get("title").await?.unwrap().as_str(),
            Some(format!("{value}-updated").as_str())
        );
    }
    Ok(())
}
