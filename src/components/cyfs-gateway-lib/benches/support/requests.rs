//! Shared fixtures for the allocation and latency benchmarks. Always drop the
//! request environment before reclaiming the original HTTP request.
use std::sync::Arc;

use cyfs_gateway_lib::{
    HttpRequestHeaderMap, HttpServer, ProcessChainConfigs, ProcessChainHttpServer, ServerError,
    ServerManager, StreamInfo, TunnelManager,
};
use cyfs_process_chain::ProcessChainLibExecutor;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Bytes;

pub type Request = http::Request<BoxBody<Bytes, ServerError>>;
pub const LOCATION: &str = "https://example.com/path";
pub const FIXED: &str = r#"return --from lib "redirect https://example.com/path";"#;
pub const ROUTE: &str = r#"match-host $REQ_host "{service}-{env}.example.com" || reject; match-path $REQ.path "/api/{node}/{plane}/**" || reject; return --from lib "redirect https://example.com/path";"#;

// Share scripts and expected responses between latency and allocation runs.
const DYNAMIC: &str = r#"return --from lib "redirect https://${REQ_host}/path";"#;
// The template above takes the generic path. These routes actually execute a
// simple variable return, with a new block-local binding for every request.
pub const ROOT_ROUTE: &str = r#"match-host $REQ_host "{service}-{env}.example.com" || reject; match-path $REQ.path "/api/{node}/{plane}/**" || reject; local destination="redirect https://${REQ_host}/path"; return --from lib $destination;"#;
// Three linked field reads, followed by the same template redirect as DYNAMIC.
pub const DOT_ROUTE: &str = r#"eq $REQ.method "GET" || reject; match-host $REQ.host "{service}-{env}.example.com" || reject; match-path $REQ.path "/api/{node}/{plane}/**" || reject; return --from lib "redirect https://${REQ_host}/path";"#;
pub const HOST_LOCATION: &str = "https://api-prod.Example.com/path";
pub const HANDLERS: &[(&str, &str, bool, &str)] = &[
    ("http_return", FIXED, false, LOCATION),
    ("http_route", ROUTE, false, LOCATION),
    ("http_pre_post", ROUTE, true, LOCATION),
    ("http_dynamic_return", DYNAMIC, false, HOST_LOCATION),
    ("http_root_route", ROOT_ROUTE, false, HOST_LOCATION),
    ("http_root_pre_post", ROOT_ROUTE, true, HOST_LOCATION),
    ("http_dot_route", DOT_ROUTE, false, HOST_LOCATION),
];

pub fn request() -> Request {
    http::Request::builder()
        .method("GET")
        .uri("/api/node1/admin/dir/file")
        .header("host", "api-prod.Example.com")
        .header("user-agent", "pc-bench")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap()
}

pub fn info() -> StreamInfo {
    StreamInfo {
        src_addr: Some("127.0.0.1:18081".into()),
        dst_addr: Some("127.0.0.1:18080".into()),
        ..Default::default()
    }
}

pub async fn setup(exec: &ProcessChainLibExecutor, register: bool) -> Request {
    let map = HttpRequestHeaderMap::new(request());
    let fork = exec.fork();
    if register {
        map.register_visitors(fork.global_env()).await.unwrap();
    }
    drop(fork);
    map.into_request().unwrap()
}

pub async fn server(
    manager: &Arc<ServerManager>,
    script: &str,
    post: bool,
) -> Arc<ProcessChainHttpServer> {
    server_version(manager, script, post, "HTTP/1.1").await
}

pub async fn server_version(
    manager: &Arc<ServerManager>,
    script: &str,
    post: bool,
    version: &str,
) -> Arc<ProcessChainHttpServer> {
    let config = |script: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: entry\n      block: |\n        {script}\n"
        ))
        .unwrap()
    };
    let mut builder = ProcessChainHttpServer::builder()
        .id("bench")
        .version(version)
        .hook_point(config(script))
        .server_mgr(Arc::downgrade(manager))
        .tunnel_manager(TunnelManager::new());
    if post {
        builder = builder.post_hook_point(config("map-add RESP x-target $REQ_target_port;"));
    }
    Arc::new(builder.build().await.unwrap())
}

pub async fn checked_handler(
    manager: &Arc<ServerManager>,
    script: &str,
    post: bool,
    location: &str,
) -> Arc<ProcessChainHttpServer> {
    let server = server(manager, script, post).await;
    let resp = server.serve_request(request(), info()).await.unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(resp.headers()["location"], location);
    if matches!(script, DYNAMIC | ROOT_ROUTE | DOT_ROUTE) {
        let mut req = request();
        req.headers_mut()
            .insert("host", "other-test.example.com".parse().unwrap());
        let other = server.serve_request(req, info()).await.unwrap();
        assert_eq!(other.status(), 302);
        assert_eq!(
            other.headers()["location"],
            "https://other-test.example.com/path"
        );
    }
    if post {
        assert_eq!(resp.headers()["x-target"], "18080");
    }
    server
}
