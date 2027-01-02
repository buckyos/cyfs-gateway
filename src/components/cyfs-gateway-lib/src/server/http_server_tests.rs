#[test]
fn the_access_log_never_shows_a_query() {
    use super::LoggableUrl;

    for input in [
        "/ndn/cyfile:ab?hint=%7B%22token%22%3A%22bkt_secret%22%7D",
        "https://z.example/bucket/v1/a/b?token=bkt_secret&version=1",
        "/plain/path",
        "/empty?",
        "/more?secret?second",
        "/encoded%3Fpart",
        "example.com:443",
        "*",
    ] {
        let expected = match input.split_once('?') {
            Some((path, _)) => format!("{path}?<redacted>"),
            None => input.to_owned(),
        };
        assert_eq!(LoggableUrl(input).to_string(), expected);
        let uri = input.parse::<http::Uri>().unwrap();
        assert_eq!(LoggableUrl(uri).to_string(), expected);
    }
    assert_eq!(LoggableUrl("-").to_string(), "-");
    assert_eq!(
        LoggableUrl(format_args!("{}?{}", "/path", "secret")).to_string(),
        "/path?<redacted>"
    );
}

use super::*;
use crate::{
    GlobalCollectionManager, GlobalProcessChains, JsExternalsManager, ServerManager,
    StreamInfo, hyper_serve_http, hyper_serve_http1,
};
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, GzipEncoder};
use buckyos_kit::init_logging;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::io::Cursor;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

struct FixedResponseServer {
    id: String,
    body: Bytes,
    content_type: &'static str,
    status: StatusCode,
    content_encoding: Option<&'static str>,
}

#[async_trait::async_trait]
impl HttpServer for FixedResponseServer {
    async fn serve_request(
        &self,
        _req: http::Request<BoxBody<Bytes, ServerError>>,
        _info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let body = self.body.clone();
        let len = body.len();
        let mut builder = http::Response::builder()
            .status(self.status)
            .header("Content-Type", self.content_type)
            .header("Content-Length", len);
        if let Some(encoding) = self.content_encoding {
            builder = builder.header("Content-Encoding", encoding);
        }
        let response = builder
            .body(Full::new(body).map_err(|e| match e {}).boxed())
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "Failed to build response: {}",
                    e
                )
            })?;
        Ok(response)
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> Version {
        Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

struct EchoBodyServer {
    id: String,
}

#[async_trait::async_trait]
impl HttpServer for EchoBodyServer {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        _info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let body_bytes = req
            .collect()
            .await
            .map_err(|e| server_err!(ServerErrorCode::StreamError, "Stream error: {}", e))?
            .to_bytes();
        let len = body_bytes.len();
        let response = http::Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/octet-stream")
            .header("Content-Length", len)
            .body(Full::new(body_bytes).map_err(|e| match e {}).boxed())
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "Failed to build response: {}",
                    e
                )
            })?;
        Ok(response)
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> Version {
        Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

/// Reflects every `x-test-*` request header back as a response header, so
/// process-chain `map-add REQ ...` effects become observable.
struct EchoHeadersServer {
    id: String,
}

#[async_trait::async_trait]
impl HttpServer for EchoHeadersServer {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        _info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let mut builder = http::Response::builder().status(StatusCode::OK);
        for (name, value) in req.headers() {
            if name.as_str().starts_with("x-test-") {
                builder = builder.header(name, value);
            }
        }
        builder
            .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "Failed to build response: {}",
                    e
                )
            })
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> Version {
        Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

const SOURCE_VARS_CHAIN: &str = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        map-add REQ X-Test-Source "S:${REQ.source_ip}:${REQ.source_port}";
        map-add REQ X-Test-Conn "C:${REQ.conn_source_ip}:${REQ.conn_source_port}";
        map-add REQ X-Test-Real "R:${REQ.real_source_ip}:${REQ.real_source_port}";
        map-add REQ X-Test-Remote "REM:${REQ_remote_ip}:${REQ_remote_port}";
        map-add REQ X-Test-Real-Remote "RR:${REQ_real_remote_ip}";
        return "server echo-headers";
"#;

async fn build_source_vars_server(
    trusted_upstreams: Vec<String>,
) -> (ProcessChainHttpServer, Arc<ServerManager>) {
    let mock_server_mgr = Arc::new(ServerManager::new());
    mock_server_mgr
        .add_server(Server::Http(Arc::new(EchoHeadersServer {
            id: "echo-headers".to_string(),
        })))
        .unwrap();
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(SOURCE_VARS_CHAIN).unwrap();
    let server = ProcessChainHttpServer::builder()
        .id("test_source_vars")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .trusted_upstreams(trusted_upstreams)
        .build()
        .await
        .unwrap();
    (server, mock_server_mgr)
}

fn source_vars_request(headers: &[(&str, &str)]) -> http::Request<BoxBody<Bytes, ServerError>> {
    let mut builder = http::Request::builder()
        .method("GET")
        .uri("http://localhost/");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap()
}

fn header_str<'a>(
    resp: &'a http::Response<BoxBody<Bytes, ServerError>>,
    name: &str,
) -> &'a str {
    resp.headers()
        .get(name)
        .map(|value| value.to_str().unwrap())
        .unwrap_or("<missing>")
}

/// The protected-header block of BuckyOS `boot_gateway.yaml` node_gateway:
/// client copies are always dropped, the RTCP identity is re-added only
/// from the stream the request arrived on.
const RTCP_IDENTITY_HEADERS_CHAIN: &str = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        match-include $REQ "X-Cyfs-Rtcp-Device" && map-remove REQ X-Cyfs-Rtcp-Device;
        match-include $REQ "X-Cyfs-Rtcp-Trust" && map-remove REQ X-Cyfs-Rtcp-Trust;
        match-include $REQ "cyfs-original-user" && map-remove REQ cyfs-original-user;
        if match-include $REQ "source_device_did" then
          map-add REQ X-Cyfs-Rtcp-Device $REQ.source_device_did;
          map-add REQ X-Cyfs-Rtcp-Trust $REQ.source_identity_trust;
        end
        map-add REQ X-Test-Device "D:${REQ?.X-Cyfs-Rtcp-Device}";
        map-add REQ X-Test-Trust "T:${REQ?.X-Cyfs-Rtcp-Trust}";
        map-add REQ X-Test-User "U:${REQ?.cyfs-original-user}";
        return "server echo-headers";
"#;

async fn rtcp_identity_headers(
    info: StreamInfo,
    headers: &[(&str, &str)],
) -> (String, String, String) {
    let mock_server_mgr = Arc::new(ServerManager::new());
    mock_server_mgr
        .add_server(Server::Http(Arc::new(EchoHeadersServer {
            id: "echo-headers".to_string(),
        })))
        .unwrap();
    let chains: ProcessChainConfigs =
        serde_yaml_ng::from_str(RTCP_IDENTITY_HEADERS_CHAIN).unwrap();
    let server = ProcessChainHttpServer::builder()
        .id("test_rtcp_identity_headers")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await
        .unwrap();
    let resp = server
        .serve_request(source_vars_request(headers), info)
        .await
        .unwrap();
    (
        header_str(&resp, "X-Test-Device").to_string(),
        header_str(&resp, "X-Test-Trust").to_string(),
        header_str(&resp, "X-Test-User").to_string(),
    )
}

#[tokio::test]
async fn test_rtcp_identity_headers_come_only_from_the_stream() {
    let forged = [
        ("X-Cyfs-Rtcp-Device", "did:web:forged.example"),
        ("x-cyfs-rtcp-trust", "method_authority_current"),
        ("cyfs-original-user", "did:web:victim.example"),
        ("source_device_did", "did:web:forged.example"),
    ];

    let rtcp = StreamInfo::new("198.51.100.20:52001".to_string()).with_source_device(
        Some("did:web:ood1.bob.example".to_string()),
        Some("trusted_zone_snapshot".to_string()),
    );
    assert_eq!(
        rtcp_identity_headers(rtcp, &forged).await,
        (
            "D:did:web:ood1.bob.example".to_string(),
            "T:trusted_zone_snapshot".to_string(),
            "U:".to_string()
        )
    );

    let plain = StreamInfo::new("203.0.113.7:443".to_string());
    assert_eq!(
        rtcp_identity_headers(plain, &forged).await,
        ("D:".to_string(), "T:".to_string(), "U:".to_string())
    );
}

#[test]
fn test_trusted_upstream_matcher() {
    let exact = TrustedUpstreamMatcher::parse("10.0.0.1").unwrap();
    assert!(exact.matches(&"10.0.0.1".parse().unwrap()));
    assert!(!exact.matches(&"10.0.0.2".parse().unwrap()));

    let net = TrustedUpstreamMatcher::parse("10.0.0.0/8").unwrap();
    assert!(net.matches(&"10.255.1.2".parse().unwrap()));
    assert!(!net.matches(&"11.0.0.1".parse().unwrap()));

    let narrow = TrustedUpstreamMatcher::parse("192.168.1.4/31").unwrap();
    assert!(narrow.matches(&"192.168.1.4".parse().unwrap()));
    assert!(narrow.matches(&"192.168.1.5".parse().unwrap()));
    assert!(!narrow.matches(&"192.168.1.6".parse().unwrap()));

    let v6 = TrustedUpstreamMatcher::parse("fd00::/8").unwrap();
    assert!(v6.matches(&"fd12::1".parse().unwrap()));
    assert!(!v6.matches(&"fe80::1".parse().unwrap()));
    // Address family mismatch never matches.
    assert!(!v6.matches(&"10.0.0.1".parse().unwrap()));

    assert!(TrustedUpstreamMatcher::parse("not-an-ip").is_err());
    assert!(TrustedUpstreamMatcher::parse("10.0.0.0/33").is_err());
    assert!(TrustedUpstreamMatcher::parse("10.0.0.0/x").is_err());
}

#[test]
fn test_resolve_trusted_forwarded_source_cases() {
    let trusted = vec![
        TrustedUpstreamMatcher::parse("127.0.0.0/8").unwrap(),
        TrustedUpstreamMatcher::parse("10.0.0.0/8").unwrap(),
    ];

    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", "203.0.113.7, 10.1.2.3".parse().unwrap());
    assert_eq!(
        resolve_trusted_forwarded_source(&headers, &trusted),
        Some("203.0.113.7".to_string())
    );

    // Rightmost untrusted entry wins even if further-left entries exist.
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        "198.51.100.1, 203.0.113.7, 10.1.2.3".parse().unwrap(),
    );
    assert_eq!(
        resolve_trusted_forwarded_source(&headers, &trusted),
        Some("203.0.113.7".to_string())
    );

    // All entries trusted: leftmost is used.
    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", "10.9.9.9, 10.1.2.3".parse().unwrap());
    assert_eq!(
        resolve_trusted_forwarded_source(&headers, &trusted),
        Some("10.9.9.9".to_string())
    );

    // Malformed entry poisons X-Forwarded-For; falls back to X-Real-IP.
    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", "garbage, 10.1.2.3".parse().unwrap());
    headers.insert("x-real-ip", "198.51.100.9".parse().unwrap());
    headers.insert("x-real-port", "7777".parse().unwrap());
    assert_eq!(
        resolve_trusted_forwarded_source(&headers, &trusted),
        Some("198.51.100.9:7777".to_string())
    );

    // No forwarded info at all.
    let headers = http::HeaderMap::new();
    assert_eq!(resolve_trusted_forwarded_source(&headers, &trusted), None);

    // Entry with a port is preserved as-is.
    let mut headers = http::HeaderMap::new();
    headers.insert("x-forwarded-for", "203.0.113.7:4443".parse().unwrap());
    assert_eq!(
        resolve_trusted_forwarded_source(&headers, &trusted),
        Some("203.0.113.7:4443".to_string())
    );
}

#[tokio::test]
async fn test_http_source_vars_direct_connection() {
    let (server, _mgr) = build_source_vars_server(vec![]).await;
    // Forged headers must not leak into the reserved source keys.
    let request = source_vars_request(&[
        ("source_ip", "6.6.6.6"),
        ("real_source_ip", "7.7.7.7"),
        ("X-Forwarded-For", "8.8.8.8"),
    ]);
    let resp = server
        .serve_request(request, StreamInfo::new("192.168.1.9:5555".to_string()))
        .await
        .unwrap();

    assert_eq!(header_str(&resp, "X-Test-Source"), "S:192.168.1.9:5555");
    assert_eq!(header_str(&resp, "X-Test-Conn"), "C:192.168.1.9:5555");
    assert_eq!(header_str(&resp, "X-Test-Real"), "R::");
    assert_eq!(header_str(&resp, "X-Test-Remote"), "REM:192.168.1.9:5555");
    assert_eq!(header_str(&resp, "X-Test-Real-Remote"), "RR:");
}

#[tokio::test]
async fn test_http_source_vars_stream_restored_source() {
    // A stack-level trusted mechanism (e.g. PROXY protocol) filled
    // StreamInfo.real_src_addr; the HTTP layer must expose it untouched.
    let (server, _mgr) = build_source_vars_server(vec![]).await;
    let request = source_vars_request(&[]);
    let info = StreamInfo::with_addrs(
        Some("127.0.0.1:9000".to_string()),
        Some("198.51.100.7:6001".to_string()),
    );
    let resp = server.serve_request(request, info).await.unwrap();

    assert_eq!(header_str(&resp, "X-Test-Source"), "S:198.51.100.7:6001");
    assert_eq!(header_str(&resp, "X-Test-Conn"), "C:127.0.0.1:9000");
    assert_eq!(header_str(&resp, "X-Test-Real"), "R:198.51.100.7:6001");
    assert_eq!(header_str(&resp, "X-Test-Remote"), "REM:198.51.100.7:6001");
    assert_eq!(header_str(&resp, "X-Test-Real-Remote"), "RR:198.51.100.7");
}

#[tokio::test]
async fn test_http_source_vars_trusted_upstream_xff() {
    let (server, _mgr) =
        build_source_vars_server(vec!["127.0.0.0/8".to_string(), "10.0.0.0/8".to_string()])
            .await;
    let request = source_vars_request(&[("X-Forwarded-For", "203.0.113.7, 10.1.2.3")]);
    let resp = server
        .serve_request(request, StreamInfo::new("127.0.0.1:4000".to_string()))
        .await
        .unwrap();

    // Trusted hops are skipped right-to-left; the client IP becomes the
    // real (and effective) source; the conn source stays the direct hop.
    assert_eq!(header_str(&resp, "X-Test-Source"), "S:203.0.113.7:");
    assert_eq!(header_str(&resp, "X-Test-Conn"), "C:127.0.0.1:4000");
    assert_eq!(header_str(&resp, "X-Test-Real"), "R:203.0.113.7:");
    assert_eq!(header_str(&resp, "X-Test-Remote"), "REM:203.0.113.7:");
    assert_eq!(header_str(&resp, "X-Test-Real-Remote"), "RR:203.0.113.7");
}

#[tokio::test]
async fn test_http_source_vars_untrusted_forwarded_headers_ignored() {
    // The direct hop is NOT in the trusted set: forwarded headers stay
    // plain input data and must not fabricate real_source_*.
    let (server, _mgr) = build_source_vars_server(vec!["10.0.0.0/8".to_string()]).await;
    let request = source_vars_request(&[
        ("X-Forwarded-For", "203.0.113.7"),
        ("X-Real-IP", "203.0.113.8"),
    ]);
    let resp = server
        .serve_request(request, StreamInfo::new("127.0.0.1:4000".to_string()))
        .await
        .unwrap();

    assert_eq!(header_str(&resp, "X-Test-Source"), "S:127.0.0.1:4000");
    assert_eq!(header_str(&resp, "X-Test-Conn"), "C:127.0.0.1:4000");
    assert_eq!(header_str(&resp, "X-Test-Real"), "R::");
    assert_eq!(header_str(&resp, "X-Test-Remote"), "REM:127.0.0.1:4000");
    assert_eq!(header_str(&resp, "X-Test-Real-Remote"), "RR:");
}

#[tokio::test]
async fn test_http_source_vars_trusted_x_real_ip_fallback() {
    let (server, _mgr) = build_source_vars_server(vec!["127.0.0.0/8".to_string()]).await;
    let request =
        source_vars_request(&[("X-Real-IP", "198.51.100.9"), ("X-Real-Port", "7777")]);
    let resp = server
        .serve_request(request, StreamInfo::new("127.0.0.1:4000".to_string()))
        .await
        .unwrap();

    assert_eq!(header_str(&resp, "X-Test-Real"), "R:198.51.100.9:7777");
    assert_eq!(header_str(&resp, "X-Test-Source"), "S:198.51.100.9:7777");
    assert_eq!(header_str(&resp, "X-Test-Remote"), "REM:198.51.100.9:7777");
}

#[tokio::test]
async fn test_http_source_vars_stream_mechanism_outranks_forwarded_headers() {
    let (server, _mgr) = build_source_vars_server(vec!["127.0.0.0/8".to_string()]).await;
    let request = source_vars_request(&[("X-Forwarded-For", "203.0.113.7")]);
    let info = StreamInfo::with_addrs(
        Some("127.0.0.1:4000".to_string()),
        Some("198.51.100.7:6001".to_string()),
    );
    let resp = server.serve_request(request, info).await.unwrap();

    assert_eq!(header_str(&resp, "X-Test-Real"), "R:198.51.100.7:6001");
    assert_eq!(header_str(&resp, "X-Test-Source"), "S:198.51.100.7:6001");
}

async fn gzip_bytes(data: &[u8]) -> Bytes {
    let cursor = Cursor::new(data.to_vec());
    let reader = tokio::io::BufReader::new(cursor);
    let mut encoder = GzipEncoder::new(reader);
    let mut output = Vec::new();
    encoder.read_to_end(&mut output).await.unwrap();
    Bytes::from(output)
}

async fn gunzip_bytes(data: Bytes) -> Bytes {
    let cursor = Cursor::new(data.to_vec());
    let reader = tokio::io::BufReader::new(cursor);
    let mut decoder = GzipDecoder::new(reader);
    let mut output = Vec::new();
    decoder.read_to_end(&mut output).await.unwrap();
    Bytes::from(output)
}

async fn brotli_decode_bytes(data: Bytes) -> Bytes {
    let cursor = Cursor::new(data.to_vec());
    let reader = tokio::io::BufReader::new(cursor);
    let mut decoder = BrotliDecoder::new(reader);
    let mut output = Vec::new();
    decoder.read_to_end(&mut output).await.unwrap();
    Bytes::from(output)
}

#[tokio::test]
async fn test_http_server_builder_creation() {
    let builder = ProcessChainHttpServer::builder();
    assert!(builder.version.is_none());
    assert!(builder.hook_point.is_none());
    assert!(builder.post_hook_point.is_none());
    assert!(builder.global_process_chains.is_none());
    assert!(builder.server_mgr.is_none());
}

#[test]
fn test_origin_form_uri_normalizes_absolute_uri() {
    assert_eq!(
        ProcessChainHttpServer::origin_form_uri(
            "http://127.0.0.1:3180/.cluster/klog/ood2/raft/append-entries?x=1",
        ),
        "/.cluster/klog/ood2/raft/append-entries?x=1"
    );
    assert_eq!(
        ProcessChainHttpServer::origin_form_uri("/kapi/klog-service"),
        "/kapi/klog-service"
    );
}

#[tokio::test]
async fn test_gzip_min_length_no_compress() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let server = FixedResponseServer {
        id: "test".to_string(),
        body: Bytes::from_static(b"small-body"),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server test";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1024;
    compression.gzip_types = vec!["text/plain".to_string()];

    let result = ProcessChainHttpServer::builder()
        .id("test_gzip_min")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = result.unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
    let vary = resp
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(vary.to_ascii_lowercase().contains("accept-encoding"));

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from_static(b"small-body"));
}

#[tokio::test]
async fn test_gzip_response_compress() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"compress-body-contents");
    let server = FixedResponseServer {
        id: "compress".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server compress";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_compress")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    assert!(resp.headers().get("content-length").is_none());
    let vary = resp
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(vary.to_ascii_lowercase().contains("accept-encoding"));

    let body = resp.collect().await.unwrap().to_bytes();
    let decoded = gunzip_bytes(body).await;
    assert_eq!(decoded, raw_body);
}

#[tokio::test]
async fn test_gzip_request_decompression() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let server = EchoBodyServer {
        id: "echo".to_string(),
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server echo";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip_request = true;

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_request")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let original = Bytes::from_static(b"request-body");
    let compressed = gzip_bytes(original.as_ref()).await;

    let request = http::Request::builder()
        .method("POST")
        .uri("http://localhost/")
        .header("Content-Encoding", "gzip")
        .body(Full::new(compressed).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, original);
}

#[tokio::test]
async fn test_gzip_response_skip_when_already_encoded() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"already-encoded");
    let server = FixedResponseServer {
        id: "encoded".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: Some("gzip"),
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server encoded";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_encoded")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, raw_body);
}

#[tokio::test]
async fn test_gzip_response_skip_for_head() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"head-body-content");
    let server = FixedResponseServer {
        id: "head".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server head";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_head")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("HEAD")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, raw_body);
}

#[tokio::test]
async fn test_gzip_response_skip_for_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let server = FixedResponseServer {
        id: "no_content".to_string(),
        body: Bytes::new(),
        content_type: "text/plain",
        status: StatusCode::NO_CONTENT,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server no_content";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_no_content")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
}

#[tokio::test]
async fn test_gzip_response_skip_for_not_modified() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let server = FixedResponseServer {
        id: "not_modified".to_string(),
        body: Bytes::new(),
        content_type: "text/plain",
        status: StatusCode::NOT_MODIFIED,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server not_modified";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_not_modified")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
}

#[tokio::test]
async fn test_brotli_response_compress() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"brotli-contents");
    let server = FixedResponseServer {
        id: "brotli".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server brotli";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.brotli = true;
    compression.gzip_vary = true;
    compression.brotli_min_length = 1;
    compression.brotli_types = vec!["text/plain".to_string()];

    let http_server = ProcessChainHttpServer::builder()
        .id("test_brotli_compress")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "br")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert_eq!(
        resp.headers()
            .get("content-encoding")
            .and_then(|value| value.to_str().ok()),
        Some("br")
    );
    assert!(resp.headers().get("content-length").is_none());
    let vary = resp
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(vary.to_ascii_lowercase().contains("accept-encoding"));

    let body = resp.collect().await.unwrap().to_bytes();
    let decoded = brotli_decode_bytes(body).await;
    assert_eq!(decoded, raw_body);
}

#[tokio::test]
async fn test_gzip_http_version_gate() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"version-gate");
    let server = FixedResponseServer {
        id: "version".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server version";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];
    compression.gzip_http_version = Version::HTTP_2;

    let http_server = ProcessChainHttpServer::builder()
        .id("test_version_gate")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .version(Version::HTTP_11)
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
    let vary = resp
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(vary.to_ascii_lowercase().contains("accept-encoding"));
    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, raw_body);
}

#[tokio::test]
async fn test_gzip_disable_user_agent() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let raw_body = Bytes::from_static(b"ua-disable");
    let server = FixedResponseServer {
        id: "ua".to_string(),
        body: raw_body.clone(),
        content_type: "text/plain",
        status: StatusCode::OK,
        content_encoding: None,
    };
    mock_server_mgr
        .add_server(Server::Http(Arc::new(server)))
        .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server ua";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let mut compression = HttpCompressionSettings::default();
    compression.gzip = true;
    compression.gzip_vary = true;
    compression.gzip_min_length = 1;
    compression.gzip_types = vec!["text/plain".to_string()];
    compression.gzip_disable = Some(Regex::new("TestAgent").unwrap());

    let http_server = ProcessChainHttpServer::builder()
        .id("test_gzip_disable")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .compression(compression)
        .build()
        .await
        .unwrap();

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .header("Accept-Encoding", "gzip")
        .header("User-Agent", "TestAgent/1.0")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let resp = http_server
        .serve_request(request, StreamInfo::default())
        .await
        .unwrap();

    assert!(resp.headers().get("content-encoding").is_none());
    let vary = resp
        .headers()
        .get("vary")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(vary.to_ascii_lowercase().contains("accept-encoding"));
    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, raw_body);
}

#[tokio::test]
async fn test_create_server_without_hook_point() {
    let mock_server_mgr = Arc::new(ServerManager::new());

    let result = ProcessChainHttpServer::builder()
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_create_server_without_inner_services() {
    let builder = ProcessChainHttpServer::builder().hook_point(vec![]);
    let result = ProcessChainHttpServer::create_server(builder).await;
    assert!(result.is_err());
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_create_server_with_invalid_version() {
    let mock_server_mgr = Arc::new(ServerManager::new());

    let result = ProcessChainHttpServer::builder()
        .version("HTTP/1.2".to_string())
        .hook_point(vec![])
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_err());
    if let Err(e) = result {
        assert_eq!(e.code(), ServerErrorCode::InvalidConfig);
    }
}

#[tokio::test]
async fn test_create_server_with_http11_version() {
    let mock_server_mgr = Arc::new(ServerManager::new());

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/1.1".to_string())
        .hook_point(vec![])
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_create_server_with_http2_version() {
    let mock_server_mgr = Arc::new(ServerManager::new());

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/2".to_string())
        .hook_point(vec![])
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_handle_http1_request_http1_server() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http1(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        conn.await.unwrap();
    });
    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_11);
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_process_chain_http_server_concurrent_pre_and_post_isolation() {
    let manager = Arc::new(ServerManager::new());
    let chains = |script: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: entry\n      block: |\n        {script}\n"
        )).unwrap()
    };
    let install = async |generation: &str| {
        let server = ProcessChainHttpServer::builder()
            .id("concurrent")
            .version("HTTP/1.1")
            .hook_point(chains(&format!(
                r#"return --from lib "redirect https://${{REQ_host}}/{generation}/${{REQ_target_port}}";"#
            )))
            .post_hook_point(chains(&format!(
                r#"map-add RESP x-target "{generation}-${{REQ_target_port}}";"#
            )))
            .tunnel_manager(TunnelManager::new())
            .server_mgr(Arc::downgrade(&manager))
            .build()
            .await
            .unwrap();
        manager.replace_server(Server::Http(Arc::new(server)));
        manager.get_http_server("concurrent").unwrap()
    };
    // Requests that already hold the old server must keep both old hooks.
    let old = install("old").await;
    let current = install("new").await;
    let retired = Arc::downgrade(&old);
    let start = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..16 {
        let (server, generation) = if i % 2 == 0 {
            (old.clone(), "old")
        } else {
            (current.clone(), "new")
        };
        let start = start.clone();
        tasks.spawn(async move {
            start.wait().await;
            for j in 0..8 {
                let port = (8000 + i * 8 + j).to_string();
                let host = format!("request-{port}.example");
                let req = source_vars_request(&[("host", &host)]);
                let info = StreamInfo {
                    src_addr: Some("127.0.0.1:1234".into()),
                    dst_addr: Some(format!("127.0.0.1:{port}")),
                    ..Default::default()
                };
                let resp = server.serve_request(req, info).await.unwrap();
                assert_eq!(resp.status(), StatusCode::FOUND);
                assert_eq!(
                    header_str(&resp, "location"),
                    format!("https://{host}/{generation}/{port}")
                );
                assert_eq!(header_str(&resp, "x-target"), format!("{generation}-{port}"));
            }
        });
    }
    drop(old);
    while let Some(task) = tasks.join_next().await {
        task.unwrap();
    }
    assert!(retired.upgrade().is_none());
}

#[test]
fn test_stream_var_count_with_partial_sources() {
    let count = ProcessChainHttpServer::stream_var_count;
    assert_eq!(count(None, None), 0);
    let info = StreamInfo {
        conn_src_addr: Some("127.0.0.1:4000".into()),
        source_hostname: Some("edge".into()),
        ..Default::default()
    };
    let mut sources = RequestSourceInfo::from_stream_info(&info);
    sources.set_real_source("203.0.113.7");
    // A restored bare IP supplies two IPs without the two matching ports.
    assert_eq!(count(None, Some(&sources)), 4);
    assert_eq!(count(Some(&info), None), 1);
    assert_eq!(count(Some(&info), Some(&sources)), 5);
}

#[tokio::test]
async fn test_request_and_post_variables_with_full_and_empty_stream_info() {
    let manager = Arc::new(ServerManager::new());
    let chains = |script: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: entry\n      block: |\n        {script}\n"
        )).unwrap()
    };
    let server = ProcessChainHttpServer::builder()
        .id("stream-fields")
        .version("HTTP/1.1")
        .hook_point(chains(r#"return --from lib "redirect https://${REQ_host}/${REQ_remote_port}/${REQ_target_port}/${REQ_source_hostname}";"#))
        .post_hook_point(chains(r#"map-add RESP x-sources "src-${REQ_conn_remote_port}-${REQ_real_remote_port}-${REQ_target_port}-${REQ_source_mac}-${REQ_source_hostname}-${REQ_source_online_secs}";"#))
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&manager))
        .build()
        .await
        .unwrap();
    let full = StreamInfo {
        src_addr: Some("198.51.100.7:6001".into()),
        conn_src_addr: Some("127.0.0.1:9000".into()),
        real_src_addr: Some("198.51.100.7:6001".into()),
        dst_addr: Some("[::1]:8080".into()),
        source_mac: Some("ab:cd".into()),
        source_hostname: Some("edge".into()),
        source_online_secs: Some("123".into()),
        ..Default::default()
    };
    let sources = RequestSourceInfo::from_stream_info(&full);
    assert_eq!(
        ProcessChainHttpServer::stream_var_count(Some(&full), Some(&sources)),
        11
    );
    let malformed = StreamInfo {
        dst_addr: Some("not-a-socket".into()),
        ..Default::default()
    };
    for (info, path, header) in [
        (full, "6001/8080/edge", "src-9000-6001-8080-ab:cd-edge-123"),
        (StreamInfo::default(), "//", "src------"),
        (malformed, "//", "src------"),
    ] {
        let request = source_vars_request(&[("host", "example.com")]);
        let resp = server.serve_request(request, info).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            header_str(&resp, "location"),
            format!("https://example.com/{path}")
        );
        assert_eq!(header_str(&resp, "x-sources"), header);
    }
}

#[tokio::test]
async fn test_post_hook_point_adds_header() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;
    let post_chains = r#"
- id: post
  priority: 1
  blocks:
    - id: post
      block: |
        map-add RESP x-test "1";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();
    let post_chains: ProcessChainConfigs = serde_yaml_ng::from_str(post_chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .post_hook_point(post_chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http1(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        conn.await.unwrap();
    });
    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(resp.headers().get("x-test").unwrap(), "1");
}

#[tokio::test]
async fn test_handle_http1_request_http2_server() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/2".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        conn.await.unwrap();
    });
    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_11);
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_handle_http2_request_http2_server() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/2".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("GET")
        .uri("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        conn.await.unwrap();
    });
    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_handle_http2_request_http1_server() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("1")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .tunnel_manager(TunnelManager::new())
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        let ret = hyper_serve_http(Box::new(server), http_server, StreamInfo::default()).await;
        assert!(ret.is_err());
    });

    let request = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("GET")
        .uri("http://localhost/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        let ret = conn.await;
        assert!(ret.is_err());
    });
    let resp = sender.send_request(request).await;
    assert!(resp.is_err());
}

#[tokio::test]
async fn test_process_chain_http_server_forward() {
    // 鍒涘缓涓�涓洃鍚�8090绔彛鐨凥TTP鏈嶅姟鍣ㄦ潵澶勭悊璇锋眰
    tokio::spawn(async move {
        use http_body_util::BodyExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:18090").await.unwrap();

        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(
                |req: http::Request<hyper::body::Incoming>| async move {
                    println!("{:?}", req.headers());
                    assert!(req.headers().get("X-Real-IP").is_some());
                    assert_eq!(
                        req.headers().get("X-Real-IP").map(|v| v.to_str().unwrap()),
                        Some("127.0.0.1")
                    );
                    assert!(req.headers().get("X-Real-Port").is_some());
                    assert_eq!(
                        req.headers()
                            .get("X-Real-Port")
                            .map(|v| v.to_str().unwrap()),
                        Some("344")
                    );
                    let _ = req.collect().await; // 娑堣垂璇锋眰浣�
                    Ok::<_, ServerError>(
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(
                                Full::new(Bytes::from("forward success"))
                                    .map_err(|e| match e {})
                                    .boxed(),
                            )
                            .unwrap(),
                    )
                },
            );

            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // 绛夊緟鏈嶅姟鍣ㄥ惎鍔�
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        map-add REQ X-Real-IP $REQ_remote_ip && map-add REQ X-Real-Port $REQ_remote_port && forward http://127.0.0.1:18090;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_forward")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(
            Box::new(server),
            http_server,
            StreamInfo::new("127.0.0.1:344".to_string()),
        )
        .await
        .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("forward success"));
}

/// A `wss://` handshake, after TLS termination, is a plain HTTP/1.1
/// `Upgrade: websocket` request. The gateway must forward the 101 and
/// then relay raw bytes in both directions on the upgraded connection.
async fn run_websocket_forward_test(rule: impl Fn(SocketAddr) -> String) {
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let service = hyper::service::service_fn(
            |mut req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.uri().to_string(), "/ws?room=1");
                assert_eq!(req.headers().get("upgrade").unwrap(), "websocket");
                let on_upgrade = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    let mut io = TokioIo::new(on_upgrade.await.unwrap());
                    let mut buf = [0u8; 64];
                    loop {
                        let n = io.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        io.write_all(b"echo:").await.unwrap();
                        io.write_all(&buf[..n]).await.unwrap();
                    }
                });
                Ok::<_, ServerError>(
                    http::Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("upgrade", "websocket")
                        .header("connection", "Upgrade")
                        .header("sec-websocket-accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
                        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
                        .unwrap(),
                )
            },
        );
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
    });

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        {}
        "#,
        rule(upstream_addr)
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let http_server = Arc::new(
        ProcessChainHttpServer::builder()
            .id("test_forward_websocket")
            .version("HTTP/1.1".to_string())
            .hook_point(chains)
            .server_mgr(Arc::downgrade(&mock_server_mgr))
            .tunnel_manager(TunnelManager::new())
            .build()
            .await
            .unwrap(),
    );

    let (client, server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        let _ = hyper_serve_http(Box::new(server), http_server, StreamInfo::default()).await;
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/ws?room=1")
        .header("host", "ws.example.com")
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
    assert_eq!(resp.headers().get("upgrade").unwrap(), "websocket");
    assert_eq!(
        resp.headers().get("sec-websocket-accept").unwrap(),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let mut io = TokioIo::new(hyper::upgrade::on(&mut resp).await.unwrap());
    let mut buf = vec![0u8; 9];
    io.write_all(b"ping").await.unwrap();
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"echo:ping");
    io.write_all(b"pong").await.unwrap();
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"echo:pong");
}

#[tokio::test]
async fn test_process_chain_http_server_forward_http_relays_websocket_upgrade() {
    run_websocket_forward_test(|addr| format!("forward http://{};", addr)).await;
}

#[tokio::test]
async fn test_process_chain_http_server_forward_group_relays_websocket_upgrade() {
    run_websocket_forward_test(|addr| {
        format!(
            "forward round_robin --next-upstream \"error,timeout,http_502\" --tries 2 http://{};",
            addr
        )
    })
    .await;
}

#[tokio::test]
async fn test_http2_request_reaches_chain_and_upstream_in_http11_shape() {
    use http_body_util::BodyExt;
    use tokio::net::TcpListener;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let service = hyper::service::service_fn(
            |req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.version(), Version::HTTP_11);
                assert_eq!(req.uri().to_string(), "/kapi/x?y=1");
                assert_eq!(req.headers().get("host").unwrap(), "zone.example");
                let cookies: Vec<_> = req.headers().get_all("cookie").iter().collect();
                assert_eq!(cookies, vec!["a=1; b=2"]);
                let _ = req.collect().await;
                Ok::<_, ServerError>(
                    http::Response::builder()
                        .status(StatusCode::OK)
                        // Connection-specific: hyper drops it on the HTTP/2 side.
                        .header("connection", "keep-alive")
                        .body(Full::new(Bytes::from("h2 ok")).map_err(|e| match e {}).boxed())
                        .unwrap(),
                )
            },
        );
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        eq ${{REQ.host}} "zone.example" || reject;
        eq ${{REQ.uri}} "/kapi/x?y=1" || reject;
        forward http://{};
        "#,
        upstream_addr
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let http_server = Arc::new(
        ProcessChainHttpServer::builder()
            .id("test_http2_shape")
            .version("HTTP/2".to_string())
            .hook_point(chains)
            .server_mgr(Arc::downgrade(&mock_server_mgr))
            .tunnel_manager(TunnelManager::new())
            .build()
            .await
            .unwrap(),
    );

    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    // What a browser sends over HTTP/2: `:authority` and no `Host`, cookie split into crumbs.
    let request = http::Request::builder()
        .version(Version::HTTP_2)
        .method("GET")
        .uri("https://zone.example/kapi/x?y=1")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(client))
        .await
        .unwrap();
    tokio::spawn(async move {
        conn.await.unwrap();
    });
    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("connection").is_none());
    assert_eq!(resp.collect().await.unwrap().to_bytes(), Bytes::from("h2 ok"));
}

#[test]
fn test_normalize_multiplexed_request_leaves_http11_and_connect_alone() {
    let mut h1 = http::Request::builder()
        .uri("http://proxy.example/a")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .body(())
        .unwrap();
    ProcessChainHttpServer::normalize_multiplexed_request(&mut h1);
    assert_eq!(h1.uri().to_string(), "http://proxy.example/a");
    assert!(h1.headers().get("host").is_none());
    assert_eq!(h1.headers().get_all("cookie").iter().count(), 2);

    let mut connect = http::Request::builder()
        .version(Version::HTTP_2)
        .method("CONNECT")
        .uri("zone.example:443")
        .body(())
        .unwrap();
    ProcessChainHttpServer::normalize_multiplexed_request(&mut connect);
    assert_eq!(connect.uri().to_string(), "zone.example:443");
    assert_eq!(connect.headers().get("host").unwrap(), "zone.example:443");

    let mut h2 = http::Request::builder()
        .version(Version::HTTP_2)
        .uri("https://user@zone.example:8443")
        .header("host", "other.example")
        .body(())
        .unwrap();
    ProcessChainHttpServer::normalize_multiplexed_request(&mut h2);
    assert_eq!(h2.uri().to_string(), "/");
    assert_eq!(h2.headers().get("host").unwrap(), "zone.example:8443");
}

#[tokio::test]
async fn test_process_chain_http_server_forward_http_base_path_keeps_origin_form_uri() {
    use http_body_util::BodyExt;
    use tokio::net::TcpListener;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let service = hyper::service::service_fn(
            |req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.uri().scheme_str(), None);
                assert_eq!(req.uri().authority(), None);
                assert_eq!(req.uri().to_string(), "/base/v1/chat?x=1");
                let _ = req.collect().await;
                Ok::<_, ServerError>(
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(
                            Full::new(Bytes::from("base path success"))
                                .map_err(|e| match e {})
                                .boxed(),
                        )
                        .unwrap(),
                )
            },
        );

        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward http://{}/base/;
        "#,
        upstream_addr
    );

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let http_server = Arc::new(
        ProcessChainHttpServer::builder()
            .id("test_forward_http_base_path")
            .version("HTTP/1.1".to_string())
            .hook_point(chains)
            .server_mgr(Arc::downgrade(&mock_server_mgr))
            .tunnel_manager(TunnelManager::new())
            .build()
            .await
            .unwrap(),
    );

    let (client, server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/v1/chat?x=1")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("base path success"));
}

#[tokio::test]
async fn test_process_chain_http_server_forward_tcp() {
    tokio::spawn(async move {
        use http_body_util::BodyExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:18091").await.unwrap();

        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(
                |req: http::Request<hyper::body::Incoming>| async move {
                    println!("{:?}", req.headers());
                    let _ = req.collect().await; // 娑堣垂璇锋眰浣�
                    Ok::<_, ServerError>(
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(
                                Full::new(Bytes::from("forward success"))
                                    .map_err(|e| match e {})
                                    .boxed(),
                            )
                            .unwrap(),
                    )
                },
            );

            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // 绛夊緟鏈嶅姟鍣ㄥ惎鍔�
    tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward tcp:///127.0.0.1:18091;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_forward")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("forward success"));
}

#[tokio::test]
async fn test_process_chain_http_server_two_hop_tcp_forward_keeps_origin_form_uri() {
    use http_body_util::BodyExt;
    use tokio::net::TcpListener;

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let service = hyper::service::service_fn(
            |req: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(req.uri().scheme_str(), None);
                assert_eq!(req.uri().authority(), None);
                assert_eq!(
                    req.uri().to_string(),
                    "/.cluster/klog-it-dv/ood2/raft/append-entries"
                );
                let _ = req.collect().await;
                Ok::<_, ServerError>(
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .body(
                            Full::new(Bytes::from("two-hop success"))
                                .map_err(|e| match e {})
                                .boxed(),
                        )
                        .unwrap(),
                )
            },
        );

        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let target_server_mgr = Arc::new(ServerManager::new());
    let target_chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward tcp:///{};
        "#,
        upstream_addr
    );
    let target_chains: ProcessChainConfigs = serde_yaml_ng::from_str(&target_chains).unwrap();
    let target_gateway = Arc::new(
        ProcessChainHttpServer::builder()
            .id("target_gateway")
            .version("HTTP/1.1".to_string())
            .hook_point(target_chains)
            .server_mgr(Arc::downgrade(&target_server_mgr))
            .tunnel_manager(TunnelManager::new())
            .build()
            .await
            .unwrap(),
    );

    let target_gateway_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_gateway_addr = target_gateway_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = target_gateway_listener.accept().await.unwrap();
        hyper_serve_http(Box::new(stream), target_gateway, StreamInfo::default())
            .await
            .unwrap();
    });

    let source_server_mgr = Arc::new(ServerManager::new());
    let source_chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward tcp:///{};
        "#,
        target_gateway_addr
    );
    let source_chains: ProcessChainConfigs = serde_yaml_ng::from_str(&source_chains).unwrap();
    let source_gateway = Arc::new(
        ProcessChainHttpServer::builder()
            .id("source_gateway")
            .version("HTTP/1.1".to_string())
            .hook_point(source_chains)
            .server_mgr(Arc::downgrade(&source_server_mgr))
            .tunnel_manager(TunnelManager::new())
            .build()
            .await
            .unwrap(),
    );

    let (client, server) = tokio::io::duplex(1024);
    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), source_gateway, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("POST")
        .uri("/.cluster/klog-it-dv/ood2/raft/append-entries")
        .header("host", "127.0.0.1:3180")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("two-hop success"));
}

#[tokio::test]
async fn test_process_chain_http_server_uses_forward_plan_from_process_chain() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let hit_count = Arc::new(AtomicUsize::new(0));
    let upstream_hit_count = hit_count.clone();
    tokio::spawn(async move {
        let (stream, _) = upstream_listener.accept().await.unwrap();
        let service =
            hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| {
                let upstream_hit_count = upstream_hit_count.clone();
                async move {
                    upstream_hit_count.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(req.uri().path(), "/plan");
                    let _ = req.collect().await;
                    Ok::<_, ServerError>(
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(
                                Full::new(Bytes::from("forward plan success"))
                                    .map_err(|e| match e {})
                                    .boxed(),
                            )
                            .unwrap(),
                    )
                }
            });

        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward round_robin --next-upstream "error,timeout" --tries 2 http://{} http://{};
        "#,
        closed_addr, upstream_addr
    );

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_forward_group_plan")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(
        result.is_ok(),
        "forward group plan server should build: {:?}",
        result.err()
    );
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/plan")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("forward plan success"));
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_process_chain_http_server_forward_err() {
    init_logging("test", false);
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward http://127.0.0.1:19999";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_forward_err")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    // 褰揻orward澶辫触鏃讹紝搴旇杩斿洖500閿欒
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[test]
fn test_upstream_sni_host_uses_upstream_host() {
    let request_url = Url::parse("https://inuy7.tbudr.top/api/v1/ai/chat/completions").unwrap();
    let sni_host = ProcessChainHttpServer::upstream_sni_host(&request_url).unwrap();
    assert_eq!(sni_host, "inuy7.tbudr.top");
}

#[test]
fn test_upstream_sni_host_ignores_inbound_host_semantics() {
    let request_url = Url::parse("https://inuy7.tbudr.top/api/v1/payment/ping").unwrap();
    let sni_host = ProcessChainHttpServer::upstream_sni_host(&request_url).unwrap();
    assert_ne!(sni_host, "sn.buckyos.ai");
    assert_eq!(sni_host, "inuy7.tbudr.top");
}

#[tokio::test]
async fn test_connect_upstream_candidates_falls_back_after_failed_address() {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = listener.accept().await.unwrap();
    });

    let unreachable_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let (stream, connected_addr) = ProcessChainHttpServer::connect_upstream_candidates(
        vec![unreachable_v6, listen_addr],
        Duration::from_millis(200),
    )
    .await
    .unwrap();

    assert_eq!(connected_addr, listen_addr);
    assert_eq!(stream.peer_addr().unwrap(), listen_addr);
}

#[tokio::test]
async fn test_connect_upstream_candidates_reports_when_all_fail() {
    let unreachable_v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let closed_v4: SocketAddr = "127.0.0.1:9".parse().unwrap();

    let (_reason, msg, _timed_out) = ProcessChainHttpServer::connect_upstream_candidates(
        vec![unreachable_v6, closed_v4],
        Duration::from_millis(200),
    )
    .await
    .unwrap_err();

    assert!(msg.contains("2001:db8::1"));
    assert!(msg.contains("127.0.0.1:9"));
}

fn timeout_config_from_yaml(yaml: &str) -> ProcessChainHttpServerConfig {
    let yaml = format!(
        r#"
id: http_timeout_test
type: http
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
          return "error 200";
{}
"#,
        yaml
    );
    serde_yaml_ng::from_str(&yaml).unwrap()
}

#[test]
fn test_http_server_timeout_config_defaults() {
    let config = timeout_config_from_yaml("");
    let timeouts = HttpServerTimeouts::from_config(&config);

    assert_eq!(
        timeouts.dns,
        Duration::from_millis(DEFAULT_HTTP_DNS_TIMEOUT_MS)
    );
    // 800ms keeps the legacy hard-coded upstream connect budget.
    assert_eq!(
        timeouts.connect,
        Duration::from_millis(DEFAULT_HTTP_CONNECT_TIMEOUT_MS)
    );
    assert_eq!(
        timeouts.tls_handshake,
        Duration::from_millis(DEFAULT_HTTP_TLS_HANDSHAKE_TIMEOUT_MS)
    );
    assert_eq!(
        timeouts.http_handshake,
        Duration::from_millis(DEFAULT_HTTP_HANDSHAKE_TIMEOUT_MS)
    );
    // Tunnel open defers to tunnel_mgr's own connect timeout by default.
    assert_eq!(timeouts.tunnel_open, Duration::ZERO);
    assert_eq!(
        timeouts.response,
        Duration::from_millis(DEFAULT_HTTP_RESPONSE_TIMEOUT_MS)
    );
    assert_eq!(
        timeouts.request_body_idle,
        Duration::from_millis(DEFAULT_HTTP_REQUEST_BODY_IDLE_TIMEOUT_MS)
    );
}

#[test]
fn test_http_server_timeout_config_overrides() {
    let yaml = r#"
dns_timeout: 1500
connect_timeout: 250ms
tls_handshake_timeout: "2s"
http_handshake_timeout: 3s
tunnel_open_timeout: 4s
response_timeout: 45000
request_body_idle_timeout: 10s
"#;
    let config = timeout_config_from_yaml(yaml);
    let timeouts = HttpServerTimeouts::from_config(&config);

    assert_eq!(timeouts.dns, Duration::from_millis(1500));
    assert_eq!(timeouts.connect, Duration::from_millis(250));
    assert_eq!(timeouts.tls_handshake, Duration::from_secs(2));
    assert_eq!(timeouts.http_handshake, Duration::from_secs(3));
    assert_eq!(timeouts.tunnel_open, Duration::from_secs(4));
    assert_eq!(timeouts.response, Duration::from_millis(45000));
    assert_eq!(timeouts.request_body_idle, Duration::from_secs(10));
}

#[test]
fn test_http_server_timeout_config_zero_disables() {
    let config = timeout_config_from_yaml("response_timeout: 0");
    let timeouts = HttpServerTimeouts::from_config(&config);

    assert_eq!(timeouts.response, Duration::ZERO);
    assert_eq!(
        timeouts.connect,
        Duration::from_millis(DEFAULT_HTTP_CONNECT_TIMEOUT_MS)
    );
}

#[test]
fn test_http_server_timeout_config_roundtrip_via_json() {
    let config = timeout_config_from_yaml("response_timeout: 6s");
    let encoded = config.get_config_json();
    let decoded: ProcessChainHttpServerConfig = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.response_timeout, Duration::from_secs(6));
    // Fields left absent keep their built-in default across a round trip.
    assert_eq!(
        decoded.connect_timeout,
        Duration::from_millis(DEFAULT_HTTP_CONNECT_TIMEOUT_MS)
    );
}

/// TCP listener that accepts connections and never answers, used to make
/// the request / response budgets fire deterministically.
async fn spawn_silent_upstream() -> SocketAddr {
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    addr
}

async fn build_forward_server(
    id: &str,
    target: SocketAddr,
    timeouts: HttpServerTimeouts,
) -> ProcessChainHttpServer {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward http://{}/";
"#,
        target
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();

    ProcessChainHttpServer::builder()
        .id(id)
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .timeouts(timeouts)
        .build()
        .await
        .unwrap()
}

fn simple_get_request(uri: &str) -> http::Request<BoxBody<Bytes, ServerError>> {
    http::Request::builder()
        .method("GET")
        .uri(uri)
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap()
}

#[test]
fn upstream_sni_error_redacts_query_only() {
    for (suffix, expected) in [("", ""), ("?nonce=secret&next=private", "?<redacted>")] {
        let url = Url::parse(&format!("file:///callback{suffix}")).unwrap();
        let err = ProcessChainHttpServer::upstream_sni_host(&url).unwrap_err();
        assert_eq!(err.code(), ServerErrorCode::InvalidConfig);
        assert!(err.msg().contains(&format!("file:///callback{expected}")));
        assert!(!err.msg().contains("secret") && !err.msg().contains("private"));
    }
}

#[tokio::test]
async fn malformed_forward_target_redacts_the_joined_request_query() {
    let server = build_forward_server(
        "invalid_upstream",
        "127.0.0.1:1".parse().unwrap(),
        HttpServerTimeouts::default(),
    )
    .await;
    let err = server
        .handle_forward_upstream(
            simple_get_request("/callback?nonce=secret&next=private"),
            "http://[invalid",
            &StreamInfo::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ServerErrorCode::InvalidConfig);
    assert!(err.msg().contains("/callback?<redacted>"));
    assert!(!err.msg().contains("secret") && !err.msg().contains("private"));
}

#[tokio::test]
async fn test_forward_to_silent_upstream_hits_response_timeout() {
    let silent = spawn_silent_upstream().await;
    let server = build_forward_server(
        "test_forward_response_timeout",
        silent,
        HttpServerTimeouts {
            response: Duration::from_millis(200),
            ..HttpServerTimeouts::default()
        },
    )
    .await;

    let started = std::time::Instant::now();
    let err = server
        .serve_request(
            simple_get_request("/api/user/sso_callback?nonce=123456&redirect_url=private"),
            StreamInfo::default(),
        )
        .await
        .expect_err("a silent upstream must not produce a response");
    let elapsed = started.elapsed();
    assert!(err.msg().contains("/api/user/sso_callback?<redacted>"));
    assert!(!err.msg().contains("123456") && !err.msg().contains("private"));

    assert_eq!(
        err.code(),
        ServerErrorCode::ResponseHeadTimeout,
        "unexpected error: {err}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "response timeout was not enforced, elapsed {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_response_deadline_starts_when_upload_finishes() {
    let upstream = spawn_silent_upstream().await;
    let head_budget = Duration::from_millis(50);
    let server = build_forward_server(
        "test_upload_head_deadline",
        upstream,
        HttpServerTimeouts {
            response: head_budget,
            request_body_idle: Duration::from_secs(60),
            ..HttpServerTimeouts::default()
        },
    )
    .await;

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (finish_tx, finish_rx) = tokio::sync::oneshot::channel();
    let upload = futures::stream::once(async move {
        started_tx.send(()).unwrap();
        finish_rx.await.unwrap();
        Ok(hyper::body::Frame::data(Bytes::from_static(b"payload")))
    });
    let request = http::Request::builder()
        .method("POST")
        .uri("/upload")
        .body(http_body_util::StreamBody::new(upload).boxed())
        .unwrap();
    let response = server.serve_request(request, StreamInfo::default());
    tokio::pin!(response);
    tokio::select! {
        result = &mut response => panic!("request ended before the body was polled: {result:?}"),
        started = started_rx => started.unwrap(),
    }

    // Hold the body open past the head budget, then let Hyper send its final frame.
    assert!(tokio::time::timeout(head_budget * 2, &mut response).await.is_err());
    let released_at = Instant::now();
    finish_tx.send(()).unwrap();
    let error = tokio::time::timeout(Duration::from_secs(10), response)
        .await
        .expect("the response-head deadline should wake the request after upload")
        .unwrap_err();
    assert_eq!(error.code(), ServerErrorCode::ResponseHeadTimeout, "{error}");
    assert!(released_at.elapsed() >= head_budget);
}

#[tokio::test]
async fn test_tls_stage_timeout_retries_by_timeout_condition() {
    use crate::forward::ForwardTarget;
    use tokio::net::TcpListener;

    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = silent.accept().await {
            held.push(stream);
        }
    });
    let healthy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy_addr = healthy.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = healthy.accept().await {
            let service = hyper::service::service_fn(
                |_req: http::Request<hyper::body::Incoming>| async move {
                    Ok::<_, ServerError>(http::Response::new(
                        Full::new(Bytes::from_static(b"healthy"))
                            .map_err(|e| match e {})
                            .boxed(),
                    ))
                },
            );
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let server = build_forward_server(
        "test_tls_timeout_retry",
        healthy_addr,
        HttpServerTimeouts {
            // Windows can take about two seconds to report loopback
            // connection refusal. Keep it distinct from a TCP timeout.
            connect: Duration::from_secs(5),
            tls_handshake: Duration::from_millis(50),
            ..HttpServerTimeouts::default()
        },
    )
    .await;

    for status_retry in [false, true] {
        let mut plan = ForwardPlan::single_url(format!("https://{silent_addr}/"));
        plan.candidates
            .push(ForwardTarget::new(format!("http://{healthy_addr}/")));
        plan.next_upstream.conditions = vec![NextUpstreamCondition::Timeout];
        plan.next_upstream.tries = 2;
        if status_retry {
            plan.next_upstream
                .conditions
                .push(NextUpstreamCondition::Http502);
            plan.next_upstream.max_body_buffer_bytes = 1024;
        }
        let response = server
            .handle_forward_group_upstream(
                simple_get_request("/retry"),
                &plan,
                &StreamInfo::default(),
            )
            .await
            .expect("TLS timeout should select the healthy candidate");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            Bytes::from_static(b"healthy")
        );

        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        plan.candidates[0] = ForwardTarget::new(format!("http://{closed_addr}/"));
        let error = server
            .handle_forward_group_upstream(
                simple_get_request("/no-retry"),
                &plan,
                &StreamInfo::default(),
            )
            .await
            .expect_err("a refused connection must not match timeout-only retry");
        assert_eq!(error.code(), ServerErrorCode::TunnelError, "{error}");
        assert!(error.msg().contains(&closed_addr.to_string()), "{error}");
    }
}

/// Test body that delivers one chunk per `gap` and then either ends or
/// stalls forever, so the body budgets can be checked against a client
/// whose size and speed are both unknown.
struct TimedBody {
    chunks: std::collections::VecDeque<Bytes>,
    gap: Duration,
    sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    stall_at_end: bool,
}

impl TimedBody {
    fn new(chunks: Vec<Bytes>, gap: Duration, stall_at_end: bool) -> Self {
        Self {
            chunks: chunks.into_iter().collect(),
            gap,
            sleep: None,
            stall_at_end,
        }
    }
}

impl hyper::body::Body for TimedBody {
    type Data = Bytes;
    type Error = ServerError;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(sleep) = this.sleep.as_mut() {
            match std::future::Future::poll(sleep.as_mut(), cx) {
                std::task::Poll::Ready(()) => this.sleep = None,
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        if let Some(chunk) = this.chunks.pop_front() {
            this.sleep = Some(Box::pin(tokio::time::sleep(this.gap)));
            return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))));
        }
        if this.stall_at_end {
            // The client stopped sending: no further frame ever arrives.
            return std::task::Poll::Pending;
        }
        std::task::Poll::Ready(None)
    }
}

#[tokio::test]
async fn test_buffer_body_is_idle_bounded_not_total_bounded() {
    let chunks: Vec<Bytes> = (0..4)
        .map(|i| Bytes::from(format!("chunk-{}", i)))
        .collect();
    let body = TimedBody::new(chunks, Duration::from_millis(60), false).boxed();

    let started = Instant::now();
    let buffered = ProcessChainHttpServer::buffer_body(body, 1024, Duration::from_millis(100))
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(buffered.unwrap().len(), 4 * 7);
    assert!(
        elapsed > Duration::from_millis(100),
        "a slow upload must survive its total time exceeding the idle budget, elapsed {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_buffer_body_cuts_client_that_stops_sending() {
    let body = TimedBody::new(
        vec![Bytes::from_static(b"partial")],
        Duration::from_millis(50),
        true,
    )
    .boxed();

    let started = Instant::now();
    let err = ProcessChainHttpServer::buffer_body(body, 1024, Duration::from_millis(100))
        .await
        .unwrap_err();

    assert_eq!(
        err.code(),
        ServerErrorCode::BodyIdleTimeout,
        "unexpected error: {err}"
    );
    assert!(err.msg().contains("100ms"), "unexpected error: {err}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "an idle client must be cut promptly, elapsed {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn test_buffer_body_over_cap_is_reported_not_truncated() {
    let body = TimedBody::new(
        vec![Bytes::from_static(b"0123456789")],
        Duration::from_millis(10),
        false,
    )
    .boxed();

    let buffered = ProcessChainHttpServer::buffer_body(body, 4, Duration::from_secs(1))
        .await
        .unwrap();

    assert!(
        buffered.is_none(),
        "an over-cap body must be reported, never replayed truncated"
    );
}

#[tokio::test]
async fn test_slow_upload_is_not_charged_against_response_head_budget() {
    use tokio::net::TcpListener;

    // Upstream that waits for the whole body before answering, like a
    // typical upload endpoint.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let service = hyper::service::service_fn(
                |req: http::Request<hyper::body::Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, ServerError>(
                        http::Response::builder()
                            .status(StatusCode::OK)
                            .body(
                                Full::new(Bytes::from("uploaded"))
                                    .map_err(|e| match e {})
                                    .boxed(),
                            )
                            .unwrap(),
                    )
                },
            );
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let server = build_forward_server(
        "test_slow_upload",
        upstream_addr,
        HttpServerTimeouts {
            // Would fire at 120ms if the head budget were counted from the
            // moment the request left the gateway.
            response: Duration::from_millis(120),
            request_body_idle: Duration::from_secs(5),
            ..HttpServerTimeouts::default()
        },
    )
    .await;

    let chunks: Vec<Bytes> = (0..4).map(|i| Bytes::from(format!("part-{}", i))).collect();
    let body = TimedBody::new(chunks, Duration::from_millis(60), false).boxed();
    let request = http::Request::builder()
        .method("POST")
        .uri("/upload")
        .body(body)
        .unwrap();

    let started = Instant::now();
    let resp = server
        .serve_request(request, StreamInfo::default())
        .await
        .expect("a slow but progressing upload must not be cut by the head budget");
    let elapsed = started.elapsed();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        elapsed > Duration::from_millis(200),
        "the upload should have outlived the head budget, elapsed {:?}",
        elapsed
    );
}

#[tokio::test]
async fn test_process_chain_http_server_redirect_default_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "redirect https://example.com/path";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_redirect_default")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("https://example.com/path")
    );
}

#[tokio::test]
async fn test_process_chain_http_server_redirect_custom_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "redirect https://example.com/permanent 301";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_redirect_custom")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        resp.headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("https://example.com/permanent")
    );
}

#[tokio::test]
async fn test_process_chain_http_server_redirect_invalid_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "redirect https://example.com/invalid 200";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_redirect_invalid")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn test_process_chain_http_server_error_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "error 404";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_error_status")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_process_chain_http_server_error_with_message() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "error 503 \"upstream unavailable\"";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_error_message")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = resp.collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from("upstream unavailable"));
}

#[tokio::test]
async fn test_process_chain_http_server_error_invalid_status() {
    let mock_server_mgr = Arc::new(ServerManager::new());
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "error 200 should fail";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let result = ProcessChainHttpServer::builder()
        .id("test_error_invalid")
        .version("HTTP/1.1".to_string())
        .hook_point(chains)
        .server_mgr(Arc::downgrade(&mock_server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await;

    assert!(result.is_ok());
    let http_server = Arc::new(result.unwrap());

    let (client, server) = tokio::io::duplex(128);

    tokio::spawn(async move {
        hyper_serve_http(Box::new(server), http_server, StreamInfo::default())
            .await
            .unwrap();
    });

    let request = http::Request::builder()
        .method("GET")
        .uri("/test")
        .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
        .unwrap();

    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(client))
        .await
        .unwrap();

    tokio::spawn(async move {
        conn.await.unwrap();
    });

    let resp = sender.send_request(request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn test_factory() {
    let config = ProcessChainHttpServerConfig {
        id: "test".to_string(),
        ty: "http".to_string(),
        version: None,
        h3_port: None,
        hook_point: ProcessChainConfigs::default(),
        post_hook_point: None,
        trusted_upstreams: Vec::new(),
        gzip: false,
        gzip_types: Vec::new(),
        gzip_min_length: default_gzip_min_length(),
        gzip_comp_level: default_gzip_comp_level(),
        gzip_http_version: default_gzip_http_version(),
        gzip_vary: false,
        gzip_disable: None,
        gzip_request: false,
        brotli: false,
        brotli_types: Vec::new(),
        brotli_min_length: default_brotli_min_length(),
        brotli_comp_level: default_brotli_comp_level(),
        dns_timeout: default_dns_timeout(),
        connect_timeout: default_connect_timeout(),
        tls_handshake_timeout: default_tls_handshake_timeout(),
        http_handshake_timeout: default_http_handshake_timeout(),
        tunnel_open_timeout: default_tunnel_open_timeout(),
        response_timeout: default_response_timeout(),
        request_body_idle_timeout: default_request_body_idle_timeout(),
    };
    let server_mgr = Arc::new(ServerManager::new());
    let context = HttpServerContext::new(
        Arc::downgrade(&server_mgr),
        Arc::new(GlobalProcessChains::new()),
        Arc::new(JsExternalsManager::new()),
        TunnelManager::new(),
        GlobalCollectionManager::create(vec![]).await.unwrap(),
    );
    let factory = ProcessChainHttpServerFactory::new();
    let result = factory
        .create(Arc::new(config), Some(Arc::new(context)))
        .await;
    assert!(result.is_ok());
}
