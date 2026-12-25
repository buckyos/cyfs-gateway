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
