//! The source is fixed before the script changes forwarded headers. Check
//! the REQ map, environment, downstream extensions and post hook together.
#[path = "../benches/support/handoff.rs"]
mod handoff;
#[allow(dead_code)]
#[path = "../benches/support/requests.rs"]
mod requests;

use std::sync::Arc;

use cyfs_gateway_lib::{
    HttpRequestProcessChainVars, HttpServer, ProcessChainConfigs, ProcessChainHttpServer, Server,
    ServerManager, StreamInfo, TunnelManager,
};

#[derive(Clone, Debug, PartialEq)]
struct Marker(usize);

fn chains(script: &str) -> ProcessChainConfigs {
    serde_yaml_ng::from_str(&format!(
        "- id: main\n  priority: 1\n  blocks:\n    - id: entry\n      block: |\n        {script}\n"
    ))
    .unwrap()
}

async fn gateway(manager: &Arc<ServerManager>, action: &str) -> ProcessChainHttpServer {
    let rewrite = concat!(
        "map-remove REQ x-forwarded-for; map-add REQ x-forwarded-for 192.0.2.99; ",
        r#"map-add REQ x-map "${REQ.source_ip}|${REQ.source_port}|${REQ.conn_source_ip}|${REQ.conn_source_port}|${REQ.real_source_ip}|${REQ.real_source_port}"; "#,
    );
    let env = "${REQ_remote_ip}|${REQ_remote_port}|${REQ_conn_remote_ip}|${REQ_conn_remote_port}|${REQ_real_remote_ip}|${REQ_real_remote_port}";
    ProcessChainHttpServer::builder()
        .id("source-snapshot")
        .version("HTTP/1.1")
        .trusted_upstreams(vec!["127.0.0.0/8".into()])
        .hook_point(chains(&format!(
            r#"{rewrite}map-add REQ x-pre "{env}"; {action}"#
        )))
        .post_hook_point(chains(&format!(r#"map-add RESP x-post "{env}";"#)))
        .server_mgr(Arc::downgrade(manager))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await
        .unwrap()
}

fn request(id: usize, forwarded: &str) -> requests::Request {
    let mut req = requests::request();
    req.headers_mut()
        .insert("x-forwarded-for", forwarded.parse().unwrap());
    req.headers_mut()
        .insert("real_source_ip", "192.0.2.98".parse().unwrap());
    req.extensions_mut().insert(Marker(id));
    // A previous hop's extension must be replaced even if every new field is absent.
    req.extensions_mut().insert(HttpRequestProcessChainVars {
        req_remote_ip: Some("stale".into()),
        req_remote_port: Some("1".into()),
        req_conn_remote_ip: Some("stale".into()),
        req_conn_remote_port: Some("2".into()),
        req_real_remote_ip: Some("127.0.0.1".into()),
        req_real_remote_port: Some("3".into()),
    });
    req
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_snapshot_survives_rewrite_and_handoff_per_request() {
    let manager = Arc::new(ServerManager::new());
    manager
        .add_server(Server::Http(Arc::new(handoff::Echo)))
        .unwrap();
    let server = Arc::new(gateway(&manager, r#"return --from lib "server echo";"#).await);
    let mut tasks = tokio::task::JoinSet::new();
    for (id, (info, xff, expected)) in [
        (
            StreamInfo::new("127.0.0.1:8001".into()),
            "203.0.113.1:443",
            "203.0.113.1|443|127.0.0.1|8001|203.0.113.1|443",
        ),
        (
            StreamInfo::new("127.0.0.1:8002".into()),
            "2001:db8::2",
            "2001:db8::2||127.0.0.1|8002|2001:db8::2|",
        ),
        (
            StreamInfo::new("192.0.2.3:8003".into()),
            "127.0.0.1",
            "192.0.2.3|8003|192.0.2.3|8003||",
        ),
        (
            StreamInfo::with_addrs(
                Some("127.0.0.1:8004".into()),
                Some("[2001:db8::4]:99".into()),
            ),
            "203.0.113.4",
            "2001:db8::4|99|127.0.0.1|8004|2001:db8::4|99",
        ),
        (StreamInfo::default(), "127.0.0.1", "|||||"),
        (
            StreamInfo::new("bad-address".into()),
            "203.0.113.5",
            "|||||",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let server = server.clone();
        tasks.spawn(async move {
            let resp = server.serve_request(request(id, xff), info).await.unwrap();
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.headers()["x-forwarded-for"], "192.0.2.99");
            for key in ["x-map", "x-pre", "x-post"] {
                assert_eq!(resp.headers()[key], expected, "{id} {key}");
            }
            assert_eq!(resp.extensions().get::<Marker>(), Some(&Marker(id)));
            let vars = resp
                .extensions()
                .get::<HttpRequestProcessChainVars>()
                .unwrap();
            let fields = [
                vars.req_remote_ip.as_deref(),
                vars.req_remote_port.as_deref(),
                vars.req_conn_remote_ip.as_deref(),
                vars.req_conn_remote_port.as_deref(),
                vars.req_real_remote_ip.as_deref(),
                vars.req_real_remote_port.as_deref(),
            ];
            assert!(
                fields
                    .into_iter()
                    .eq(expected.split('|').map(|s| (!s.is_empty()).then_some(s))),
                "{id} {vars:?}"
            );
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn post_hook_keeps_ingress_source_without_a_downstream_service() {
    let manager = Arc::new(ServerManager::new());
    for (action, status) in [
        (requests::FIXED, 302),
        (r#"return --from lib "server missing";"#, 502),
    ] {
        let server = gateway(&manager, action).await;
        let resp = server
            .serve_request(
                request(0, "203.0.113.7"),
                StreamInfo::new("127.0.0.1:8000".into()),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), status);
        assert_eq!(
            resp.headers()["x-post"],
            "203.0.113.7||127.0.0.1|8000|203.0.113.7|"
        );
    }
}

#[tokio::test]
async fn hyper_request_map_is_scoped_and_reclaimable() {
    use cyfs_process_chain::{HyperHttpRequestHeaderMap, MapCollection};
    use hyper::{Response, body::Bytes, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A real Incoming body without a listener or fixed port.
    let (mut peer, stream) = tokio::io::duplex(4096);
    let serve = http1::Builder::new().serve_connection(
        TokioIo::new(stream),
        service_fn(|req| async {
            let map = HyperHttpRequestHeaderMap::new(req);
            assert!(map.is_request_scoped());
            assert_eq!(
                map.get("host").await.unwrap().unwrap().as_str(),
                Some("route.test")
            );
            let req = map.into_request().unwrap();
            assert_eq!(req.uri(), "/check");
            Ok::<_, std::convert::Infallible>(Response::new(http_body_util::Empty::<Bytes>::new()))
        }),
    );
    let client = async {
        peer.write_all(b"GET /check HTTP/1.1\r\nHost: route.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = String::new();
        peer.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "));
    };
    let (result, ()) = tokio::join!(serve, client);
    result.unwrap();
}
