//! Keep the request as seen on arrival distinct from the one handed to a service.
//! Run the logger in its own test executable to avoid changing other tests.
#[allow(dead_code)]
#[path = "../benches/support/requests.rs"]
mod requests;

use cyfs_gateway_lib::{
    HttpRequestProcessChainVars, HttpServer, Server, ServerError, ServerManager, ServerResult,
    StreamInfo, VerifiedDispatchContext,
};
use http::{Response, Version};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Bytes;
use log::LevelFilter;
use std::sync::{Arc, Mutex};

struct Capture(Mutex<Vec<String>>);
static LOGS: Capture = Capture(Mutex::new(Vec::new()));

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        if record.target().ends_with("::http_server") {
            let msg = record.args().to_string();
            if msg.contains(" - - ")
                || msg.starts_with("process_chain_reject ")
                || msg.starts_with("process_chain_error ")
                || msg.contains("no http server ")
            {
                self.0.lock().unwrap().push(msg);
            }
        }
    }

    fn flush(&self) {}
}

struct Receiver;

#[async_trait::async_trait]
impl HttpServer for Receiver {
    async fn serve_request(
        &self,
        req: requests::Request,
        _: StreamInfo,
    ) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
        assert_eq!(req.headers()["host"], "rewritten.example");
        assert_eq!(req.uri(), "/rewritten");
        assert_eq!(req.method(), "PATCH");
        assert!(!req.headers().contains_key("authorization"));
        let vars = req
            .extensions()
            .get::<HttpRequestProcessChainVars>()
            .unwrap();
        assert_eq!(vars.req_remote_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(vars.req_remote_port.as_deref(), Some("6001"));
        assert_eq!(vars.req_conn_remote_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(vars.req_conn_remote_port.as_deref(), Some("9000"));
        assert_eq!(vars.req_real_remote_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(vars.req_real_remote_port.as_deref(), Some("6001"));
        let ctx = req.extensions().get::<VerifiedDispatchContext>().unwrap();
        assert_eq!(ctx.principal, "did:bns:bob");
        assert_eq!(ctx.ingress, "bench");
        assert!(ctx.received_at_ms > 0);
        assert_eq!(ctx.target, "https://original.example/mail");
        assert_eq!(
            ctx.credentials,
            vec![("authorization".to_owned(), "test-value".to_owned())]
        );
        Ok(Response::new(
            Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
        ))
    }

    fn id(&self) -> String {
        "receiver".into()
    }
    fn http_version(&self) -> Version {
        Version::HTTP_11
    }
    fn http3_port(&self) -> Option<u16> {
        None
    }
}

fn incoming(h2: bool) -> requests::Request {
    let mut req = requests::request();
    if h2 {
        *req.version_mut() = Version::HTTP_2;
        *req.uri_mut() = "https://Original.example/m%61il?key=private-query"
            .parse()
            .unwrap();
        req.headers_mut().remove("host");
    } else {
        *req.uri_mut() = "/m%61il?key=private-query".parse().unwrap();
        req.headers_mut()
            .insert("host", "Original.example".parse().unwrap());
    }
    req.headers_mut()
        .insert("authorization", "test-value".parse().unwrap());
    req.headers_mut()
        .insert("x-forwarded-for", "192.0.2.7".parse().unwrap());
    req.headers_mut().insert(
        "referer",
        "https://origin.example/?id=private-ref".parse().unwrap(),
    );
    req
}

#[tokio::test]
async fn original_metadata_survives_header_changes_and_log_filtering() {
    log::set_logger(&LOGS).unwrap();
    let manager = Arc::new(ServerManager::new());
    manager
        .add_server(Server::Http(Arc::new(Receiver)))
        .unwrap();
    let rewrite = concat!(
        "map-remove REQ host; map-add REQ host rewritten.example; ",
        "map-add REQ uri \"/rewritten\"; map-add REQ method PATCH; ",
        "map-remove REQ authorization;",
    );
    let send = requests::server(
        &manager,
        &format!(r#"{rewrite} export AUTH_principal=did:bns:bob; return "server receiver";"#),
        true,
    )
    .await;
    let reject = requests::server(&manager, &format!("{rewrite} reject;"), false).await;
    let absent = requests::server(
        &manager,
        &format!(r#"{rewrite} return "server missing";"#),
        false,
    )
    .await;
    for level in [
        LevelFilter::Off,
        LevelFilter::Error,
        LevelFilter::Info,
        LevelFilter::Debug,
    ] {
        log::set_max_level(level);
        for h2 in [false, true] {
            let info = StreamInfo {
                src_addr: Some("198.51.100.7:6001".into()),
                conn_src_addr: Some("127.0.0.1:9000".into()),
                real_src_addr: Some("198.51.100.7:6001".into()),
                ..requests::info()
            };
            LOGS.0.lock().unwrap().clear();
            let resp = send
                .serve_request(incoming(h2), info.clone())
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.headers()["x-target"], "18080");
            let resp = reject
                .serve_request(incoming(h2), info.clone())
                .await
                .unwrap();
            assert_eq!(resp.status(), 403);
            let resp = absent.serve_request(incoming(h2), info).await.unwrap();
            assert_eq!(resp.status(), 502);
            let records = std::mem::take(&mut *LOGS.0.lock().unwrap());
            assert_eq!(
                records.len(),
                usize::from(level >= LevelFilter::Info) * 3
                    + usize::from(level >= LevelFilter::Debug)
                    + usize::from(level >= LevelFilter::Error),
                "{records:?}"
            );
            for line in records {
                assert!(
                    line.contains("Original.example") && line.contains("/m%61il?<redacted>"),
                    "{line}"
                );
                assert!(
                    !line.contains("private-") && !line.contains("rewritten.example"),
                    "{line}"
                );
                if line.contains(" - - ") {
                    let version = if h2 { "HTTP/2.0" } else { "HTTP/1.1" };
                    assert_eq!(
                        line,
                        format!(
                            r#"198.51.100.7:6001 - - "GET /m%61il?<redacted> {version}" host="Original.example" ua="pc-bench" referer="https://origin.example/?<redacted>" xff="192.0.2.7" server="bench""#
                        )
                    );
                } else if line.starts_with("process_chain_reject ") {
                    assert!(line.contains("method=GET "), "{line}");
                }
            }
        }
    }
    let fixed = requests::server(&manager, requests::FIXED, false).await;
    log::set_max_level(LevelFilter::Info);
    for invalid in [false, true] {
        let mut req = requests::request();
        req.headers_mut().clear();
        if invalid {
            for name in ["host", "user-agent", "referer", "x-forwarded-for"] {
                req.headers_mut()
                    .insert(name, http::HeaderValue::from_bytes(&[0xff]).unwrap());
            }
        }
        *req.uri_mut() = "http://example.com/request?private-query".parse().unwrap();
        let response = fixed
            .serve_request(req, StreamInfo::default())
            .await
            .unwrap();
        assert_eq!(response.status(), 302);
        assert_eq!(
            std::mem::take(&mut *LOGS.0.lock().unwrap()),
            [
                r#"unknown - - "GET http://example.com/request?<redacted> HTTP/1.1" host="none" ua="-" referer="-" xff="-" server="bench""#
            ]
        );
    }

    log::set_max_level(LevelFilter::Off);
    // With an explicit error, the ordinary HTTP response contains the
    // error value. A dispatch must use the original target and a public reason.
    let failed = requests::server(
        &manager,
        &format!(r#"{rewrite} error --from lib "broken";"#),
        false,
    )
    .await;
    log::set_max_level(LevelFilter::Debug);
    let resp = failed
        .serve_request(incoming(false), StreamInfo::default())
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.into_body().collect().await.unwrap().to_bytes(),
        "broken"
    );
    let logs = std::mem::take(&mut *LOGS.0.lock().unwrap());
    assert!(
        logs.iter()
            .any(|msg| msg.starts_with("process_chain_error ")
                && msg.contains("method=GET ")
                && msg.contains("Original.example")
                && msg.contains("message=broken")
                && !msg.contains("private-query")),
        "{logs:?}"
    );
    log::set_max_level(LevelFilter::Off);
    let unmatched = requests::server(&manager, &format!(r#"{rewrite} eq 1 2;"#), false).await;
    let bad_map = requests::server(
        &manager,
        &format!(r#"{rewrite} local broken=value; map-add broken k v;"#),
        false,
    )
    .await;

    // The ingress method and query determine dispatch, even after rewriting.
    // An invalid target keeps the existing empty-target rejection semantics.
    for (uri, host, expected) in [
        (
            "/m%61il?dispatch-status=id",
            Some("Original.example"),
            "https://original.example/mail",
        ),
        (
            "http://original.example/m%61il?dispatch-status=id",
            None,
            "https://original.example/mail",
        ),
        (
            "http://original.example/m%61il?dispatch-status=id",
            Some("ORIGINAL.example"),
            "https://original.example/mail",
        ),
        (
            "http://other.example/m%61il?dispatch-status=id",
            Some("Original.example"),
            "",
        ),
        ("/m%61il?dispatch-status=id", Some("invalid:8080"), ""),
        ("/m%61il?dispatch-status=id", None, ""),
        ("/m%2Fail?dispatch-status=id", Some("original.example"), ""),
    ] {
        let mut req = incoming(false);
        *req.uri_mut() = uri.parse().unwrap();
        if let Some(host) = host {
            req.headers_mut().insert("host", host.parse().unwrap());
        } else {
            req.headers_mut().remove("host");
        }
        check_rejection(reject.as_ref(), req, 403, expected, "policy-denied").await;
    }

    // Named-object PUTs depend on the original method and content type.
    // A missing service can have both a principal and a dispatch rejection.
    let drop_request = requests::server(&manager, &format!("{rewrite} drop;"), false).await;
    let missing = requests::server(
        &manager,
        &format!(r#"{rewrite} export AUTH_principal=did:bns:bob; return "server missing";"#),
        false,
    )
    .await;
    for (server, status, reason) in [
        (&reject, 403, "policy-denied"),
        (&drop_request, 403, "dropped"),
        (&missing, 502, "routing-failed"),
        (&failed, 502, "routing-failed"),
        (&bad_map, 502, "routing-failed"),
        (&unmatched, 404, "no-handler"),
    ] {
        let mut req = incoming(true);
        *req.method_mut() = http::Method::PUT;
        req.headers_mut().insert(
            "content-type",
            http::HeaderValue::from_static("application/cyfs-named-object+json"),
        );
        check_rejection(
            server.as_ref(),
            req,
            status,
            "https://original.example/mail",
            reason,
        )
        .await;
    }
}

async fn check_rejection(
    server: &dyn HttpServer,
    req: requests::Request,
    status: u16,
    target: &str,
    reason: &str,
) {
    let response = server
        .serve_request(req, StreamInfo::default())
        .await
        .unwrap();
    assert_eq!(response.status(), status);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let result: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["target"], target);
    assert_eq!(result["reason"], reason);
}
