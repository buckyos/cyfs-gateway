//! JS may keep its own state between calls. A finished fork must release
//! HTTP objects before the gateway reclaims the request and the response.
#[path = "../benches/support/handoff.rs"]
mod handoff;
#[allow(dead_code)]
#[path = "../benches/support/requests.rs"]
mod requests;
use cyfs_gateway_lib::{
    HttpServer, JsExternalsManager, ProcessChainConfigs, ProcessChainHttpServer, Server,
    ServerManager, TunnelManager,
};
use std::sync::Arc;

fn chains(script: &str) -> ProcessChainConfigs {
    serde_yaml_ng::from_str(&format!(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        {script}\n"
    ))
    .unwrap()
}

async fn gateway(
    manager: &Arc<ServerManager>,
    js: &Arc<JsExternalsManager>,
    script: &str,
    post: Option<&str>,
) -> ProcessChainHttpServer {
    let mut builder = ProcessChainHttpServer::builder()
        .id("js")
        .version("HTTP/1.1")
        .hook_point(chains(&format!(
            r#"{script} return --from lib "server echo";"#
        )))
        .server_mgr(Arc::downgrade(manager))
        .js_externals(js.clone())
        .tunnel_manager(TunnelManager::new());
    if let Some(post) = post {
        builder = builder.post_hook_point(chains(post));
    }
    builder.build().await.unwrap()
}

#[tokio::test]
async fn js_scalar_command_releases_request_for_handoff() {
    let manager = Arc::new(ServerManager::new());
    manager
        .add_server(Server::Http(Arc::new(handoff::Echo)))
        .unwrap();
    let js = Arc::new(JsExternalsManager::new());
    js.add_js_external(
        "allow_host",
        r#"function allow_host(ctx, host) {return host === "api-prod.Example.com";}"#.into(),
    )
    .await
    .unwrap();
    let server = gateway(&manager, &js, "call allow_host $REQ_host || reject;", None).await;
    drop(js);
    let response = server
        .serve_request(requests::request(), requests::info())
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn js_header_maps_expire_after_handoff_even_if_saved() {
    let manager = Arc::new(ServerManager::new());
    manager
        .add_server(Server::Http(Arc::new(handoff::Echo)))
        .unwrap();
    let js = Arc::new(JsExternalsManager::new());
    js.add_js_external(
        "stamp",
        r#"
        let previous;
        function stamp(ctx, map, name, key) {
            if (previous) {
                try { previous.get("host"); throw new Error("map retained"); }
                catch (e) { if (!String(e).includes("expired")) throw e; }
            }
            previous = ctx.env().get(name);
            const value = name === "REQ" ? map.get("host") : map.get("x-pre");
            previous.insert(key, value);
            return true;
        }
    "#
        .into(),
    )
    .await
    .unwrap();
    let server = gateway(
        &manager,
        &js,
        r#"call stamp $REQ "REQ" "x-pre" || reject;"#,
        Some(r#"call stamp $RESP "RESP" "x-post";"#),
    )
    .await;
    drop(js);
    for host in ["one.example", "two.example", "three.example"] {
        let mut req = requests::request();
        req.headers_mut().insert("host", host.parse().unwrap());
        let response = server.serve_request(req, requests::info()).await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-pre"], host);
        assert_eq!(response.headers()["x-post"], host);
    }
}

#[tokio::test]
async fn js_map_insert_new_does_not_overwrite_a_previous_value() -> Result<(), String> {
    use cyfs_process_chain::{CollectionValue, HookPoint, HookPointEnv, MemoryMapCollection};
    // The previous Map-as-Set prototype failed before reaching the second insert.
    let env = HookPointEnv::new("test", std::env::temp_dir());
    env.register_js_external_command("append_once", r#"
        function append_once(ctx) {
            const map = ctx.env().get("data");
            return map.insert_new("ok", "yes") && !map.insert_new("ok", "no") && map.get("ok") === "yes";
        }
    "#.into()).await?;
    let hook = HookPoint::new("append_once");
    hook.load_process_chain_lib(
        "routes",
        0,
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[
        call append_once && return --from lib "ok";
        return --from lib "wrong";
    ]]></block></process_chain></root>"#,
    )
    .await?;
    let exec = env
        .link_hook_point(&hook)
        .await?
        .prepare_exec_lib("routes")?;
    for _ in 0..2 {
        let next = exec.fork();
        let data = MemoryMapCollection::new_ref();
        next.global_env()
            .create("data", CollectionValue::Map(data.clone()))
            .await?;
        assert_eq!(next.execute_lib().await?.value_ref().as_str(), Some("ok"));
        assert_eq!(data.get("ok").await?.unwrap().as_str(), Some("yes"));
    }
    Ok(())
}

// The outer argument is temporary, so it has to survive the call. Keeping
// that same wrapper in JS must not block either HTTP ownership transfer.
#[tokio::test]
async fn js_nested_maps_expire_without_retaining_request_or_response() {
    let manager = Arc::new(ServerManager::new());
    manager
        .add_server(Server::Http(Arc::new(handoff::Echo)))
        .unwrap();
    let js = Arc::new(JsExternalsManager::new());
    js.add_js_external(
        "nested",
        r#"
        let previous, leaf;
        function nested(ctx, outer, phase) {
            for (const old of [previous, leaf]) {
                if (!old) continue;
                try { old.get("host"); return false; }
                catch (e) { if (!String(e).includes("expired")) throw e; }
            }
            previous = outer;
            leaf = outer.get("box").get("map");
            if (phase === "request") {
                leaf.insert("x-pre", leaf.get("host"));
            } else {
                leaf.insert("x-post", leaf.get("x-pre"));
            }
            return true;
        }"#
        .into(),
    )
    .await
    .unwrap();
    let server = gateway(
        &manager,
        &js,
        r#"call nested {box: {map: $REQ}} "request" || reject;"#,
        Some(r#"call nested {box: {map: $RESP}} "response" || reject;"#),
    )
    .await;
    for host in ["a.example", "b.example"] {
        let mut req = requests::request();
        req.headers_mut().insert("host", host.parse().unwrap());
        let resp = server.serve_request(req, requests::info()).await.unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["x-pre"], host);
        assert_eq!(resp.headers()["x-post"], host);
    }
}
