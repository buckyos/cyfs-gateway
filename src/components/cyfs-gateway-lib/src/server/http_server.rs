use super::dispatch::*;
use super::http_compression::{
    CompressionRequestInfo, HttpCompressionSettings, apply_request_decompression,
    apply_response_compression,
};
use super::{into_server_err, server_err};
use crate::forward::{
    BalanceMethod, ForwardFailureRegistry, ForwardPlan, HttpMethodClass, NextUpstreamCondition,
    apply_least_time_via_tunnel_mgr,
};
use crate::global_process_chains::{GlobalProcessChainsRef, create_process_chain_executor};
use crate::tunnel_url_status::TunnelFailureReason;
use crate::{
    GlobalCollectionManagerRef, HttpRequestHeaderMap, HttpRequestProcessChainVars,
    HttpResponseHeaderMap, HttpServer, JsExternalsManagerRef, ProcessChainConfigs,
    RequestSourceInfo, Server, ServerConfig, ServerContext, ServerContextRef, ServerError,
    ServerErrorCode, ServerFactory, ServerManagerWeakRef, ServerResult, StreamInfo, TunnelManager,
    get_external_commands,
};
use cyfs_process_chain::{CollectionValue, CommandControl, EnvRef, ProcessChainLibExecutor};
use http::Version;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Request, StatusCode, http};
use hyper_util::rt::TokioIo;
use regex::Regex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::Notify;
use tokio::time::{Duration, timeout};
use tokio_rustls::TlsConnector;
use url::Url;

/// A trusted upstream entry: a single IP (`10.0.0.1`) or a CIDR block
/// (`10.0.0.0/8`, `fd00::/8`).
#[derive(Debug, Clone)]
pub struct TrustedUpstreamMatcher {
    network: IpAddr,
    prefix_len: u8,
}

impl TrustedUpstreamMatcher {
    pub fn parse(pattern: &str) -> Result<Self, String> {
        let pattern = pattern.trim();
        let (addr_str, prefix) = match pattern.split_once('/') {
            Some((addr, prefix)) => {
                let prefix: u8 = prefix
                    .parse()
                    .map_err(|_| format!("invalid CIDR prefix in '{}'", pattern))?;
                (addr, Some(prefix))
            }
            None => (pattern, None),
        };
        let network: IpAddr = addr_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address in '{}'", pattern))?;
        let max_prefix = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = prefix.unwrap_or(max_prefix);
        if prefix_len > max_prefix {
            return Err(format!("CIDR prefix out of range in '{}'", pattern));
        }
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        fn prefix_eq(a: &[u8], b: &[u8], prefix_len: u8) -> bool {
            let full = (prefix_len / 8) as usize;
            let rem = prefix_len % 8;
            if a[..full] != b[..full] {
                return false;
            }
            if rem == 0 {
                return true;
            }
            let mask = 0xffu8 << (8 - rem);
            (a[full] & mask) == (b[full] & mask)
        }
        match (&self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                prefix_eq(&net.octets(), &ip.octets(), self.prefix_len)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_eq(&net.octets(), &ip.octets(), self.prefix_len)
            }
            _ => false,
        }
    }
}

pub fn parse_trusted_upstreams(patterns: &[String]) -> ServerResult<Vec<TrustedUpstreamMatcher>> {
    patterns
        .iter()
        .map(|pattern| {
            TrustedUpstreamMatcher::parse(pattern)
                .map_err(|e| server_err!(ServerErrorCode::InvalidConfig, "{}", e))
        })
        .collect()
}

fn parse_forwarded_entry(entry: &str) -> Option<(String, IpAddr)> {
    let entry = entry.trim();
    if entry.is_empty() {
        return None;
    }
    if let Ok(addr) = entry.parse::<SocketAddr>() {
        return Some((entry.to_string(), addr.ip()));
    }
    if let Ok(ip) = entry.parse::<IpAddr>() {
        return Some((entry.to_string(), ip));
    }
    None
}

/// Derive the original client address from forwarded headers sent by a
/// trusted upstream. Walks `X-Forwarded-For` right-to-left, skipping trusted
/// hops; the first untrusted entry is the client (if every entry is trusted,
/// the leftmost one is used). A malformed entry poisons the whole header.
/// Falls back to `X-Real-IP` (+ optional `X-Real-Port`).
fn resolve_trusted_forwarded_source(
    headers: &http::HeaderMap,
    trusted: &[TrustedUpstreamMatcher],
) -> Option<String> {
    let mut entries: Vec<String> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        if let Ok(value) = value.to_str() {
            entries.extend(
                value
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            );
        }
    }

    let mut candidate: Option<String> = None;
    for entry in entries.iter().rev() {
        match parse_forwarded_entry(entry) {
            Some((addr, ip)) => {
                candidate = Some(addr);
                if !trusted.iter().any(|m| m.matches(&ip)) {
                    break;
                }
            }
            None => {
                candidate = None;
                break;
            }
        }
    }
    if candidate.is_some() {
        return candidate;
    }

    let real_ip = headers.get("x-real-ip")?.to_str().ok()?.trim().to_string();
    if let Ok(addr) = real_ip.parse::<SocketAddr>() {
        return Some(addr.to_string());
    }
    let ip = real_ip.parse::<IpAddr>().ok()?;
    if let Some(port) = headers
        .get("x-real-port")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u16>().ok())
    {
        return Some(SocketAddr::new(ip, port).to_string());
    }
    Some(ip.to_string())
}

/// Built-in defaults for the per-stage timeouts described by
/// [`HttpServerTimeouts`]. Every value can be overridden (or disabled with
/// `0`) from the HTTP server config.
pub const DEFAULT_HTTP_DNS_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HTTP_CONNECT_TIMEOUT_MS: u64 = 800;
pub const DEFAULT_HTTP_TLS_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HTTP_HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_HTTP_TUNNEL_OPEN_TIMEOUT_MS: u64 = 0;
pub const DEFAULT_HTTP_RESPONSE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_HTTP_REQUEST_BODY_IDLE_TIMEOUT_MS: u64 = 60_000;

fn default_dns_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_DNS_TIMEOUT_MS)
}

fn default_connect_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_CONNECT_TIMEOUT_MS)
}

fn default_tls_handshake_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_TLS_HANDSHAKE_TIMEOUT_MS)
}

fn default_http_handshake_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_HANDSHAKE_TIMEOUT_MS)
}

fn default_tunnel_open_timeout() -> Duration {
    // `0` means the tunnel manager's own connect timeout is used.
    Duration::from_millis(DEFAULT_HTTP_TUNNEL_OPEN_TIMEOUT_MS)
}

fn default_response_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_RESPONSE_TIMEOUT_MS)
}

fn default_request_body_idle_timeout() -> Duration {
    Duration::from_millis(DEFAULT_HTTP_REQUEST_BODY_IDLE_TIMEOUT_MS)
}

/// Serde adapter for the per-stage timeouts. Accepts either a bare
/// integer (milliseconds) or a duration string such as `"800ms"`, `"5s"` or
/// `"2m"`. `0` means "no bound at this layer"; an absent field uses its
/// built-in default.
mod timeout_duration {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum RawValue {
        Millis(u64),
        Text(String),
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        match RawValue::deserialize(deserializer)? {
            RawValue::Millis(millis) => Ok(Duration::from_millis(millis)),
            RawValue::Text(text) => {
                crate::forward::parse_duration_str(&text).map_err(serde::de::Error::custom)
            }
        }
    }

    /// Serialize as milliseconds; a disabled bound becomes `0`.
    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u64(value.as_millis() as u64)
    }
}

/// Per-stage timeouts applied while serving one HTTP request.
///
/// Every stage of the request that can block on an external peer starts under
/// one of these budgets. A zero duration means "no bound at this layer";
/// for `tunnel_open`, zero delegates to the tunnel manager's own connect
/// timeout.
///
/// Running a process chain (`hook_point` / `post_hook_point`) is deliberately
/// not covered here: chain execution stays unbounded, because a chain command
/// can legitimately block on work whose duration is not predictable at this
/// layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpServerTimeouts {
    /// Name resolution of the upstream host (`http` / `https` forward).
    pub dns: Duration,
    /// One single TCP connect attempt against one resolved upstream address.
    pub connect: Duration,
    /// TLS handshake with the upstream.
    pub tls_handshake: Duration,
    /// HTTP/1 client connection handshake over an established byte stream
    /// (direct socket, TLS socket or tunnel stream).
    pub http_handshake: Duration,
    /// Opening the tunnel stream on the tunnel forwarding path. Zero means
    /// the bound comes from `tunnel_mgr`'s own `connect_timeout`.
    pub tunnel_open: Duration,
    /// Waiting for the upstream response head after the request was sent.
    /// The response body streams after this point and is bounded by the
    /// stream idle timeout of the stack, not by this value.
    ///
    /// The clock starts when the outbound request body has been fully
    /// written (for a body-less request: when the request was handed to the
    /// connection), so a slow upload is never charged against it.
    pub response: Duration,
    /// Gap allowed between two successive inbound request body chunks, both
    /// while the body is streamed upstream and while the forward-group
    /// status-retry path buffers it.
    ///
    /// This is an *idle* bound, not a total budget: a request body has no
    /// predictable size or duration, so a healthy but large or slow upload
    /// may take arbitrarily long as long as it keeps making progress. Only a
    /// client that stops sending is cut off.
    pub request_body_idle: Duration,
}

impl Default for HttpServerTimeouts {
    fn default() -> Self {
        Self {
            dns: default_dns_timeout(),
            connect: default_connect_timeout(),
            tls_handshake: default_tls_handshake_timeout(),
            http_handshake: default_http_handshake_timeout(),
            tunnel_open: default_tunnel_open_timeout(),
            response: default_response_timeout(),
            request_body_idle: default_request_body_idle_timeout(),
        }
    }
}

impl HttpServerTimeouts {
    /// Runtime table for one server instance. Absent config fields already
    /// carry the built-in defaults, `0` means the bound is disabled.
    pub fn from_config(config: &ProcessChainHttpServerConfig) -> Self {
        Self {
            dns: config.dns_timeout,
            connect: config.connect_timeout,
            tls_handshake: config.tls_handshake_timeout,
            http_handshake: config.http_handshake_timeout,
            tunnel_open: config.tunnel_open_timeout,
            response: config.response_timeout,
            request_body_idle: config.request_body_idle_timeout,
        }
    }

    /// Run `fut` under `budget`. Zero keeps the stage unbounded, `Ok(())`
    /// from the caller's point of view means "finished inside the budget".
    async fn guard<F, T>(budget: Duration, fut: F) -> Result<T, ()>
    where
        F: std::future::Future<Output = T>,
    {
        if budget.is_zero() {
            Ok(fut.await)
        } else {
            match timeout(budget, fut).await {
                Ok(value) => Ok(value),
                Err(_) => Err(()),
            }
        }
    }
}

/// Which budget ended the wait for the upstream response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeadWaitFailure {
    /// The client stopped sending the request body.
    BodyIdle,
    /// The request was (fully) handed over, but the upstream did not answer.
    ResponseHead,
}

/// Progress of the outbound request body.
///
/// A request body has no predictable size and no predictable transfer time,
/// so a single "the whole send + response-head exchange must finish within X"
/// budget would cut off healthy large or slow uploads. The wait is therefore
/// bounded per phase instead:
///
/// - while the body is still being written, only an idle gap longer than the
///   request body idle budget fails the attempt;
/// - the upstream response-head budget is counted from the moment the body
///   finished (for a body-less request: from when the request was handed to
///   the connection).
#[derive(Debug)]
struct BodyProgress {
    state: Mutex<BodyProgressState>,
    changed: Notify,
}

#[derive(Debug, Default)]
struct BodyProgressState {
    last_activity: Option<Instant>,
    finished_at: Option<Instant>,
}

impl BodyProgress {
    fn new(body_already_done: bool) -> Self {
        let now = Instant::now();
        let state = if body_already_done {
            BodyProgressState {
                last_activity: Some(now),
                finished_at: Some(now),
            }
        } else {
            BodyProgressState::default()
        };
        Self {
            state: Mutex::new(state),
            changed: Notify::new(),
        }
    }

    fn mark_activity(&self) {
        let now = Instant::now();
        if let Ok(mut state) = self.state.lock() {
            state.last_activity = Some(now);
        }
        self.changed.notify_one();
    }

    fn mark_finished(&self) {
        let now = Instant::now();
        if let Ok(mut state) = self.state.lock() {
            if state.finished_at.is_some() {
                return;
            }
            state.last_activity = Some(now);
            state.finished_at = Some(now);
        }
        self.changed.notify_one();
    }

    fn snapshot(&self) -> (Option<Instant>, Option<Instant>) {
        match self.state.lock() {
            Ok(state) => (state.last_activity, state.finished_at),
            Err(_) => (None, None),
        }
    }

    /// Next instant at which waiting is no longer justified, together with
    /// the budget it belongs to. `None` means the wait is unbounded.
    fn next_deadline(
        &self,
        started: Instant,
        body_idle_budget: Duration,
        head_budget: Duration,
    ) -> Option<(Instant, HeadWaitFailure)> {
        let (last_activity, finished_at) = self.snapshot();
        if let Some(finished_at) = finished_at {
            if head_budget.is_zero() {
                return None;
            }
            return finished_at
                .checked_add(head_budget)
                .map(|deadline| (deadline, HeadWaitFailure::ResponseHead));
        }
        if !body_idle_budget.is_zero() {
            let base = last_activity.unwrap_or(started);
            return base
                .checked_add(body_idle_budget)
                .map(|deadline| (deadline, HeadWaitFailure::BodyIdle));
        }
        // Body idle bound disabled: fall back to the head budget counted from
        // the moment the request was handed to the connection.
        if head_budget.is_zero() {
            return None;
        }
        started
            .checked_add(head_budget)
            .map(|deadline| (deadline, HeadWaitFailure::ResponseHead))
    }
}

/// Wraps the outbound request body so [`BodyProgress`] observes every chunk
/// the client body actually delivers, including the end of the stream.
struct ProgressTrackedBody<B> {
    inner: B,
    progress: Arc<BodyProgress>,
}

impl<B> hyper::body::Body for ProgressTrackedBody<B>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            std::task::Poll::Ready(Some(Ok(frame))) => {
                this.progress.mark_activity();
                std::task::Poll::Ready(Some(Ok(frame)))
            }
            std::task::Poll::Ready(Some(Err(e))) => {
                this.progress.mark_finished();
                std::task::Poll::Ready(Some(Err(e)))
            }
            std::task::Poll::Ready(None) => {
                this.progress.mark_finished();
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        // Some bodies (a `Full` body, an empty request body) report their end
        // through `size_hint`/`is_end_stream` without ever being polled again.
        let done = self.inner.is_end_stream();
        if done {
            self.progress.mark_finished();
        }
        done
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

pub struct ProcessChainHttpServerBuilder {
    id: Option<String>,
    version: Option<String>,
    h3_port: Option<u16>,
    hook_point: Option<ProcessChainConfigs>,
    post_hook_point: Option<ProcessChainConfigs>,
    global_process_chains: Option<GlobalProcessChainsRef>,
    js_externals: Option<JsExternalsManagerRef>,
    server_mgr: Option<ServerManagerWeakRef>,
    tunnel_manager: Option<TunnelManager>,
    global_collection_manager: Option<GlobalCollectionManagerRef>,
    compression: HttpCompressionSettings,
    trusted_upstreams: Vec<String>,
    timeouts: HttpServerTimeouts,
}

// Add setter methods for HttpServerBuilder
impl ProcessChainHttpServerBuilder {
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    pub fn hook_point(mut self, hook_point: ProcessChainConfigs) -> Self {
        self.hook_point = Some(hook_point);
        self
    }

    pub fn post_hook_point(mut self, post_hook_point: ProcessChainConfigs) -> Self {
        self.post_hook_point = Some(post_hook_point);
        self
    }

    pub fn global_process_chains(mut self, global_process_chains: GlobalProcessChainsRef) -> Self {
        self.global_process_chains = Some(global_process_chains);
        self
    }

    pub fn js_externals(mut self, js_externals: JsExternalsManagerRef) -> Self {
        self.js_externals = Some(js_externals);
        self
    }

    pub fn server_mgr(mut self, server_mgr: ServerManagerWeakRef) -> Self {
        self.server_mgr = Some(server_mgr);
        self
    }

    pub fn h3_port(mut self, h3_port: u16) -> Self {
        self.h3_port = Some(h3_port);
        self
    }

    pub fn tunnel_manager(mut self, tunnel_manager: TunnelManager) -> Self {
        self.tunnel_manager = Some(tunnel_manager);
        self
    }

    pub fn global_collection_manager(
        mut self,
        global_collection_manager: GlobalCollectionManagerRef,
    ) -> Self {
        self.global_collection_manager = Some(global_collection_manager);
        self
    }

    pub fn compression(mut self, compression: HttpCompressionSettings) -> Self {
        self.compression = compression;
        self
    }

    /// Upstream IPs/CIDRs whose `X-Forwarded-For` / `X-Real-IP` headers may be
    /// converted into `real_source_*`. Forwarded headers from any other peer
    /// are treated as plain input data.
    pub fn trusted_upstreams(mut self, trusted_upstreams: Vec<String>) -> Self {
        self.trusted_upstreams = trusted_upstreams;
        self
    }

    /// Per-stage timeouts for upstream work started by this server
    /// (DNS / connect / TLS / HTTP handshake / tunnel open / response head /
    /// request body). Process-chain execution is not bounded here.
    pub fn timeouts(mut self, timeouts: HttpServerTimeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub async fn build(self) -> ServerResult<ProcessChainHttpServer> {
        ProcessChainHttpServer::create_server(self).await
    }

    fn build_compression_settings(
        config: &ProcessChainHttpServerConfig,
    ) -> ServerResult<HttpCompressionSettings> {
        let gzip_http_version = parse_gzip_http_version(&config.gzip_http_version)?;
        let gzip_disable = match config.gzip_disable.as_ref() {
            Some(expr) => Some(Regex::new(expr).map_err(|e| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "invalid gzip_disable regex: {}",
                    e
                )
            })?),
            None => None,
        };

        Ok(HttpCompressionSettings {
            gzip: config.gzip,
            gzip_request: config.gzip_request,
            gzip_types: normalize_content_types(&config.gzip_types),
            gzip_min_length: config.gzip_min_length,
            gzip_comp_level: clamp_gzip_comp_level(config.gzip_comp_level),
            gzip_http_version,
            gzip_vary: config.gzip_vary,
            gzip_disable,
            brotli: config.brotli,
            brotli_types: normalize_content_types(&config.brotli_types),
            brotli_min_length: config.brotli_min_length,
            brotli_comp_level: clamp_brotli_comp_level(config.brotli_comp_level),
        })
    }
}

pub struct ProcessChainHttpServer {
    id: String,
    version: http::Version,
    h3_port: Option<u16>,
    server_mgr: ServerManagerWeakRef,
    executor: Arc<Mutex<ProcessChainLibExecutor>>,
    post_executor: Option<Arc<Mutex<ProcessChainLibExecutor>>>,
    tunnel_manager: TunnelManager,
    compression: HttpCompressionSettings,
    trusted_upstreams: Vec<TrustedUpstreamMatcher>,
    timeouts: HttpServerTimeouts,
}

#[derive(Debug)]
struct NoCertificateVerifier;

impl ServerCertVerifier for NoCertificateVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer,
        _intermediates: &[CertificateDer],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

impl Drop for ProcessChainHttpServer {
    fn drop(&mut self) {
        debug!("ProcessChainHttpServer {} drop", self.id);
    }
}

impl ProcessChainHttpServer {
    fn request_header_value<'a>(
        req: &'a http::Request<BoxBody<Bytes, ServerError>>,
        name: &str,
    ) -> &'a str {
        req.headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("-")
    }

    fn request_version(version: http::Version) -> &'static str {
        match version {
            http::Version::HTTP_09 => "HTTP/0.9",
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_11 => "HTTP/1.1",
            http::Version::HTTP_2 => "HTTP/2.0",
            http::Version::HTTP_3 => "HTTP/3.0",
            _ => "HTTP/?",
        }
    }

    fn upstream_sni_host(request_url: &Url) -> ServerResult<String> {
        request_url
            .host_str()
            .map(|h| h.to_string())
            .ok_or_else(|| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "Missing SNI host for upstream: {}",
                    request_url
                )
            })
    }

    /// Connect outcome carrying the bucket needed for tunnel_mgr history
    /// classification (§6.7.3). Used by `connect_upstream_with_fallback`
    /// so callers can write the right `TunnelFailureReason` without
    /// re-parsing error strings.
    fn classify_connect_errors(errors: &[(String, String, bool)]) -> TunnelFailureReason {
        // errors: (addr, message, is_timeout)
        // Prefer the most specific bucket. ConnectRefused beats Timeout
        // beats anything else, since refusal is a definitive signal that
        // the host exists but isn't listening.
        let mut saw_refused = false;
        let mut saw_timeout = false;
        for (_, msg, is_timeout) in errors {
            if *is_timeout {
                saw_timeout = true;
            } else if msg.to_ascii_lowercase().contains("refused") {
                saw_refused = true;
            }
        }
        if saw_refused {
            TunnelFailureReason::ConnectRefused
        } else if saw_timeout {
            TunnelFailureReason::ConnectTimeout
        } else {
            TunnelFailureReason::PreConnectRoute
        }
    }

    async fn connect_upstream_candidates(
        candidates: Vec<SocketAddr>,
        connect_timeout: Duration,
    ) -> Result<(TcpStream, SocketAddr), (TunnelFailureReason, String, bool)> {
        if candidates.is_empty() {
            return Err((
                TunnelFailureReason::PreConnectDns,
                "No upstream socket addresses resolved".to_string(),
                false,
            ));
        }

        let mut errors: Vec<(String, String, bool)> = Vec::new();
        for addr in candidates {
            match HttpServerTimeouts::guard(connect_timeout, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => return Ok((stream, addr)),
                Ok(Err(err)) => errors.push((
                    addr.to_string(),
                    err.to_string(),
                    err.kind() == std::io::ErrorKind::TimedOut,
                )),
                Err(()) => {
                    errors.push((
                        addr.to_string(),
                        format!("connect timeout after {}ms", connect_timeout.as_millis()),
                        true,
                    ));
                }
            }
        }

        let reason = Self::classify_connect_errors(&errors);
        let msg = errors
            .into_iter()
            .map(|(a, m, _)| format!("{} ({})", a, m))
            .collect::<Vec<_>>()
            .join(", ");
        let timed_out = reason == TunnelFailureReason::ConnectTimeout;
        Err((reason, msg, timed_out))
    }

    async fn connect_upstream_with_fallback(
        connect_host: &str,
        connect_port: u16,
        dns_timeout: Duration,
        connect_timeout: Duration,
    ) -> Result<(TcpStream, SocketAddr), (TunnelFailureReason, String, bool)> {
        let candidates: Vec<SocketAddr> =
            match HttpServerTimeouts::guard(dns_timeout, lookup_host((connect_host, connect_port)))
                .await
            {
                Ok(Ok(it)) => it.collect(),
                Ok(Err(e)) => {
                    let is_timeout = e.kind() == std::io::ErrorKind::TimedOut;
                    return Err((
                        TunnelFailureReason::PreConnectDns,
                        format!("resolve {}:{} failed: {}", connect_host, connect_port, e),
                        is_timeout,
                    ));
                }
                Err(()) => {
                    return Err((
                        TunnelFailureReason::PreConnectDns,
                        format!(
                            "resolve {}:{} timed out after {}ms",
                            connect_host,
                            connect_port,
                            dns_timeout.as_millis()
                        ),
                        true,
                    ));
                }
            };
        Self::connect_upstream_candidates(candidates, connect_timeout).await
    }

    /// Resolve the upstream host and connect to the first address that
    /// answers, using the timeouts configured for this server instance.
    async fn connect_upstream_with_configured_timeouts(
        &self,
        connect_host: &str,
        connect_port: u16,
    ) -> Result<(TcpStream, SocketAddr), (TunnelFailureReason, String, bool)> {
        Self::connect_upstream_with_fallback(
            connect_host,
            connect_port,
            self.timeouts.dns,
            self.timeouts.connect,
        )
        .await
    }

    /// Send one upstream request and wait for its response head.
    ///
    /// The wait is phase-aware, because a request body has no predictable
    /// size and no predictable transfer time:
    /// - while the body is still streaming, the attempt only fails when the
    ///   client is idle for longer than `body_idle_budget`;
    /// - `head_budget` is counted from the moment the body finished, so a
    ///   long but healthy upload is never charged against the upstream.
    ///
    /// The response body keeps streaming after this call returns. A timeout
    /// here means "the upstream accepted the request but did not answer",
    /// which §6.7.2 classifies as upstream application health, not URL
    /// reachability — it is deliberately not written back to `tunnel_mgr`.
    async fn send_upstream_request<B>(
        sender: &mut hyper::client::conn::http1::SendRequest<ProgressTrackedBody<B>>,
        req: http::Request<B>,
        upstream: &str,
        head_budget: Duration,
        body_idle_budget: Duration,
        client_upgrade: Option<hyper::upgrade::OnUpgrade>,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>>
    where
        B: hyper::body::Body<Data = Bytes> + Send + Sync + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body_done = req.body().is_end_stream();
        let progress = Arc::new(BodyProgress::new(body_done));
        let (parts, body) = req.into_parts();
        // The connection is typed by the body it writes, so the wrapper is
        // built here and the sender is parameterized by `ProgressTrackedBody`.
        let req = http::Request::from_parts(
            parts,
            ProgressTrackedBody {
                inner: body,
                progress: progress.clone(),
            },
        );

        let started = Instant::now();
        let mut response = Box::pin(sender.send_request(req));
        let outcome = loop {
            // Register before reading progress so a body completion between
            // the snapshot and select cannot leave the old deadline in force.
            let changed = progress.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            match progress.next_deadline(started, body_idle_budget, head_budget) {
                None => tokio::select! {
                    resp = &mut response => break Ok(resp),
                    _ = &mut changed => continue,
                },
                Some((deadline, failure)) => {
                    if Instant::now() >= deadline {
                        break Err(failure);
                    }
                    let sleep = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline));
                    tokio::pin!(sleep);
                    tokio::select! {
                        resp = &mut response => break Ok(resp),
                        _ = &mut changed => continue,
                        _ = &mut sleep => continue,
                    }
                }
            }
        };
        let resp = match outcome {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                return Err(server_err!(
                    ServerErrorCode::TunnelError,
                    "Failed to request upstream {}: {}",
                    upstream,
                    e
                ));
            }
            Err(HeadWaitFailure::BodyIdle) => {
                warn!(
                    "upstream request to {} aborted: request body idle for {}ms",
                    upstream,
                    body_idle_budget.as_millis()
                );
                return Err(server_err!(
                    ServerErrorCode::BodyIdleTimeout,
                    "Failed to request upstream {}: request body idle for {}ms",
                    upstream,
                    body_idle_budget.as_millis()
                ));
            }
            Err(HeadWaitFailure::ResponseHead) => {
                warn!(
                    "upstream {} did not send a response head within {}ms of the request body",
                    upstream,
                    head_budget.as_millis()
                );
                return Err(server_err!(
                    ServerErrorCode::ResponseHeadTimeout,
                    "Failed to request upstream {}: response head timeout after {}ms",
                    upstream,
                    head_budget.as_millis()
                ));
            }
        };
        let mut resp = resp;
        spawn_upgrade_relay_if_switching(&mut resp, client_upgrade, upstream);
        Ok(resp.map(|body| {
            body.map_err(|e| ServerError::new(ServerErrorCode::StreamError, format!("{:?}", e)))
                .boxed()
        }))
    }

    /// Best-effort: parse a candidate URL string into a `Url` suitable
    /// as the tunnel_mgr history key. Returns `None` if parsing fails;
    /// callers fall back to skipping history writeback in that case
    /// (we never want history bookkeeping to mask the real error).
    fn upstream_history_key(target_url: &str) -> Option<Url> {
        Url::parse(target_url).ok()
    }

    /// HTTP/2 and HTTP/3 carry the target host in `:authority` (hyper puts it into an absolute
    /// URI, and browsers send no `Host`) and may split `cookie` into several fields. Dispatch,
    /// the `REQ` map (`REQ.host`, `REQ.uri`) and the HTTP/1.1 upstream requests all expect the
    /// HTTP/1.1 shape, so a multiplexed request is brought to it first: `Host` from `:authority`
    /// (RFC 9110 §7.2), an origin-form URI, and one `cookie` field (RFC 9113 §8.2.3).
    fn normalize_multiplexed_request<B>(req: &mut http::Request<B>) {
        if req.version() < Version::HTTP_2 {
            return;
        }
        if let Some(authority) = req.uri().authority() {
            // `:authority` must not carry userinfo; a client that sends some anyway does not get it into `Host`.
            let host = authority.as_str().rsplit('@').next().unwrap_or_default();
            if let Ok(value) = http::HeaderValue::from_str(host) {
                req.headers_mut().insert(http::header::HOST, value);
            }
        }
        // A plain CONNECT has no path: its authority-form target stays as it is.
        if req.method() != http::Method::CONNECT && req.uri().authority().is_some() {
            let origin = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
            if let Ok(uri) = origin.parse::<http::Uri>() {
                *req.uri_mut() = uri;
            }
        }
        let headers = req.headers_mut();
        if headers.get_all(http::header::COOKIE).iter().nth(1).is_some() {
            let mut joined = Vec::new();
            for value in headers.get_all(http::header::COOKIE) {
                if !joined.is_empty() {
                    joined.extend_from_slice(b"; ");
                }
                joined.extend_from_slice(value.as_bytes());
            }
            if let Ok(value) = http::HeaderValue::from_bytes(&joined) {
                headers.insert(http::header::COOKIE, value);
            }
        }
    }

    fn origin_form_uri(raw_uri: &str) -> String {
        if raw_uri.starts_with('/') {
            return raw_uri.to_string();
        }

        if let Ok(url) = Url::parse(raw_uri) {
            let mut origin = url.path().to_string();
            if origin.is_empty() {
                origin.push('/');
            }
            if let Some(query) = url.query() {
                origin.push('?');
                origin.push_str(query);
            }
            return origin;
        }

        raw_uri.to_string()
    }

    pub fn builder() -> ProcessChainHttpServerBuilder {
        ProcessChainHttpServerBuilder {
            id: None,
            version: None,
            h3_port: None,
            hook_point: None,
            post_hook_point: None,
            global_process_chains: None,
            js_externals: None,
            server_mgr: None,
            tunnel_manager: None,
            global_collection_manager: None,
            compression: HttpCompressionSettings::default(),
            trusted_upstreams: Vec::new(),
            timeouts: HttpServerTimeouts::default(),
        }
    }

    async fn create_server(
        builder: ProcessChainHttpServerBuilder,
    ) -> ServerResult<ProcessChainHttpServer> {
        if builder.id.is_none() {
            return Err(server_err!(ServerErrorCode::InvalidConfig, "id is none"));
        }

        if builder.hook_point.is_none() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "hook_point is none"
            ));
        }

        let server_mgr = builder.server_mgr.ok_or(server_err!(
            ServerErrorCode::InvalidConfig,
            "server_mgr is none"
        ))?;
        let server_mgr_ref = server_mgr.upgrade().ok_or(server_err!(
            ServerErrorCode::InvalidConfig,
            "server_mgr is unavailable"
        ))?;

        if builder.tunnel_manager.is_none() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "tunnel_manager is none"
            ));
        }

        let version: http::Version = match builder.version {
            Some(ref version) => match version.as_str() {
                "HTTP/0.9" => http::Version::HTTP_09,
                "HTTP/1.0" => http::Version::HTTP_10,
                "HTTP/1.1" => http::Version::HTTP_11,
                "HTTP/2" => http::Version::HTTP_2,
                "HTTP/3" => http::Version::HTTP_3,
                _ => {
                    return Err(server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid http version"
                    ));
                }
            },
            None => http::Version::HTTP_11,
        };

        let global_process_chains = builder.global_process_chains.clone();
        let global_collection_manager = builder.global_collection_manager.clone();
        let external_commands = Some(get_external_commands(Arc::downgrade(&server_mgr_ref)));
        let (executor, _) = create_process_chain_executor(
            builder.hook_point.as_ref().unwrap(),
            global_process_chains.clone(),
            global_collection_manager.clone(),
            external_commands.clone(),
            builder.js_externals.clone(),
        )
        .await
        .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;
        let post_executor = if let Some(post_hook_point) = builder.post_hook_point.as_ref() {
            let (post_executor, _) = create_process_chain_executor(
                post_hook_point,
                global_process_chains,
                global_collection_manager,
                external_commands,
                builder.js_externals,
            )
            .await
            .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;
            Some(Arc::new(Mutex::new(post_executor)))
        } else {
            None
        };
        let trusted_upstreams = parse_trusted_upstreams(&builder.trusted_upstreams)?;
        Ok(ProcessChainHttpServer {
            id: builder.id.unwrap(),
            version,
            h3_port: builder.h3_port,
            server_mgr,
            executor: Arc::new(Mutex::new(executor)),
            post_executor,
            tunnel_manager: builder.tunnel_manager.unwrap(),
            compression: builder.compression,
            trusted_upstreams,
            timeouts: builder.timeouts,
        })
    }

    fn inject_forward_headers(header: &mut http::HeaderMap, info: &StreamInfo) {
        let Some(addr) = info
            .src_addr
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok())
        else {
            return;
        };
        let ip = addr.ip().to_string();
        let port = addr.port().to_string();
        if !header.contains_key("X-Real-IP") {
            if let Ok(v) = http::HeaderValue::from_str(&ip) {
                header.insert("X-Real-IP", v);
            }
        }
        if !header.contains_key("X-Real-Port") {
            if let Ok(v) = http::HeaderValue::from_str(&port) {
                header.insert("X-Real-Port", v);
            }
        }
        let xff = match header.get("X-Forwarded-For").and_then(|v| v.to_str().ok()) {
            Some(existing) => format!("{}, {}", existing, ip),
            None => ip,
        };
        if let Ok(v) = http::HeaderValue::from_str(&xff) {
            header.insert("X-Forwarded-For", v);
        }
    }

    async fn handle_forward_upstream(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        target_url: &str,
        info: &StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let mut slot = Some(req);
        let mut timed_out = false;
        self.forward_to_candidate(&mut slot, target_url, info, &mut timed_out)
            .await
    }

    /// Forward the request held by `req_slot` to `target_url`.
    ///
    /// Per §6.3 of `forward机制升级需求.md` the caller must distinguish
    /// connect-stage failures (retryable on next candidate) from
    /// after-body-consumed failures (not retryable). This is signalled
    /// through `req_slot`:
    /// - `Ok(resp)`: `*req_slot == None`. The body has been sent.
    /// - `Err(_)` with `*req_slot == Some(_)`: failure occurred during
    ///   DNS / TCP / TLS / http1 handshake / tunnel open. The body is
    ///   intact and the caller may retry against another candidate.
    /// - `Err(_)` with `*req_slot == None`: failure occurred after the
    ///   body started transmitting. Not retryable.
    async fn forward_to_candidate(
        &self,
        req_slot: &mut Option<http::Request<BoxBody<Bytes, ServerError>>>,
        target_url: &str,
        info: &StreamInfo,
        timed_out: &mut bool,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let (org_url, mut header, method, version, host_header) = {
            let req_ref = req_slot
                .as_ref()
                .expect("forward_to_candidate: req_slot must be Some on entry");
            let mut h = req_ref.headers().clone();
            Self::inject_forward_headers(&mut h, info);
            let host = req_ref
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            (
                req_ref.uri().to_string(),
                h,
                req_ref.method().clone(),
                req_ref.version(),
                host,
            )
        };
        let client_origin_uri = Self::origin_form_uri(org_url.as_str());
        // Trim URL boundary slashes so we don't end up with "//" when target_url ends with '/'
        // and the request path starts with '/'.
        let raw_url = if target_url.ends_with('/') || client_origin_uri.starts_with('/') {
            let base = target_url.trim_end_matches('/');
            let path = client_origin_uri.trim_start_matches('/');
            format!("{}/{}", base, path)
        } else {
            format!("{}{}", target_url, client_origin_uri)
        };
        let request_url = Url::parse(&raw_url).map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "Failed to parse request upstream url {}: {}",
                raw_url,
                e
            )
        })?;
        let upstream_origin_uri = Self::origin_form_uri(request_url.as_str());
        debug!("handle_upstream url: {}", request_url);
        // Per §6.7 we report the outcome of every business attempt to
        // tunnel_mgr against the *candidate* URL (target_url), not the
        // joined request_url with the user's path. Otherwise every
        // distinct path becomes a separate history entry. Skip writeback
        // when the candidate URL fails to parse — that's a config error,
        // not a reachability signal.
        let history_key = Self::upstream_history_key(target_url);
        let scheme = request_url.scheme();
        match scheme {
            "http" => {
                let connect_host = request_url.host_str().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream host in url: {}",
                        request_url
                    )
                })?;
                let connect_port = request_url.port_or_known_default().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream port in url: {}",
                        request_url
                    )
                })?;

                // Pre-flight TCP connect to validate reachability before
                // the body is consumed. Failure here keeps `req_slot`
                // intact so the caller can retry on another candidate
                // per §6.3.
                let started = std::time::Instant::now();
                let (tcp_stream, connected_addr) = match self
                    .connect_upstream_with_configured_timeouts(connect_host, connect_port)
                    .await
                {
                    Ok(v) => v,
                    Err((reason, msg, is_timeout)) => {
                        if let Some(key) = history_key.as_ref() {
                            self.tunnel_manager
                                .record_business_failure(key, reason, Some(&msg))
                                .await;
                        }
                        *timed_out = is_timeout;
                        return Err(server_err!(
                            ServerErrorCode::TunnelError,
                            "Failed to connect upstream candidates: {}",
                            msg
                        ));
                    }
                };

                let handshake_budget = self.timeouts.http_handshake;
                let handshake = HttpServerTimeouts::guard(
                    handshake_budget,
                    hyper::client::conn::http1::handshake(TokioIo::new(tcp_stream)),
                )
                .await;
                let (mut sender, conn) = match handshake {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        if let Some(key) = history_key.as_ref() {
                            let detail = e.to_string();
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TunnelOpen,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build http client connection to {}: {}",
                            connected_addr,
                            e
                        ));
                    }
                    Err(()) => {
                        *timed_out = true;
                        let detail = format!(
                            "http handshake timeout after {}ms",
                            handshake_budget.as_millis()
                        );
                        if let Some(key) = history_key.as_ref() {
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TunnelOpen,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build http client connection to {}: {}",
                            connected_addr,
                            detail
                        ));
                    }
                };

                if let Some(key) = history_key.as_ref() {
                    self.tunnel_manager
                        .record_business_success(key, Some(started.elapsed()))
                        .await;
                }
                tokio::spawn(async move {
                    if let Err(e) = conn.with_upgrades().await {
                        debug!("http upstream connection closed with error: {}", e);
                    }
                });

                let _ = version;
                let _ = host_header;
                // Connection up — taking the body now is the
                // commitment point. Any subsequent failure is
                // post-body and non-retryable.
                let mut req = req_slot
                    .take()
                    .expect("forward_to_candidate: req_slot drained mid-flight");
                let client_upgrade = take_client_upgrade(&mut req);
                let body = req
                    .into_body()
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                    .boxed();
                let mut upstream_req = Request::builder()
                    .method(method)
                    .uri(upstream_origin_uri.as_str())
                    .body(body)
                    .map_err(|e| {
                        server_err!(
                            ServerErrorCode::InvalidConfig,
                            "Failed to build request: {}",
                            e
                        )
                    })?;
                *upstream_req.headers_mut() = std::mem::take(&mut header);

                let resp = Self::send_upstream_request(
                    &mut sender,
                    upstream_req,
                    request_url.as_str(),
                    self.timeouts.response,
                    self.timeouts.request_body_idle,
                    client_upgrade,
                )
                .await?;
                let resp = resp.map(|body| {
                    body.map_err(|e| {
                        ServerError::new(ServerErrorCode::StreamError, format!("{:?}", e))
                    })
                    .boxed()
                });
                Ok(resp)
            }
            "https" => {
                let upstream_http_version = match version {
                    http::Version::HTTP_10 => http::Version::HTTP_10,
                    http::Version::HTTP_11 => http::Version::HTTP_11,
                    _ => http::Version::HTTP_11,
                };

                let connect_host = request_url.host_str().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream host in url: {}",
                        request_url
                    )
                })?;
                let connect_port = request_url.port_or_known_default().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream port in url: {}",
                        request_url
                    )
                })?;

                // SNI must target the upstream host, not the inbound Host header.
                let sni_host = Self::upstream_sni_host(&request_url)?;

                // Wall-clock timer for "connection establishment" — TCP
                // connect through hyper handshake. send_request /
                // upstream app processing is excluded so RTT history
                // reflects path quality, not application latency.
                let started = std::time::Instant::now();

                let (tcp_stream, connected_addr) = match self
                    .connect_upstream_with_configured_timeouts(connect_host, connect_port)
                    .await
                {
                    Ok(v) => v,
                    Err((reason, msg, is_timeout)) => {
                        if let Some(key) = history_key.as_ref() {
                            self.tunnel_manager
                                .record_business_failure(key, reason, Some(&msg))
                                .await;
                        }
                        *timed_out = is_timeout;
                        return Err(server_err!(
                            ServerErrorCode::TunnelError,
                            "Failed to connect upstream candidates: {}",
                            msg
                        ));
                    }
                };

                let tls_config = ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| {
                    server_err!(ServerErrorCode::InvalidConfig, "Invalid tls config: {}", e)
                })?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerifier))
                .with_no_client_auth();
                let tls_connector = TlsConnector::from(Arc::new(tls_config));
                let server_name = ServerName::try_from(sni_host.clone()).map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Invalid upstream host for tls {}: {}",
                        sni_host,
                        e
                    )
                })?;
                let tls_budget = self.timeouts.tls_handshake;
                let tls_handshake = HttpServerTimeouts::guard(
                    tls_budget,
                    tls_connector.connect(server_name, tcp_stream),
                )
                .await;
                let tls_stream = match tls_handshake {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        if let Some(key) = history_key.as_ref() {
                            let detail = e.to_string();
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TlsHandshake,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::InvalidConfig,
                            "Failed tls handshake with upstream {} via {}: {}",
                            sni_host,
                            connected_addr,
                            e
                        ));
                    }
                    Err(()) => {
                        *timed_out = true;
                        let detail =
                            format!("tls handshake timeout after {}ms", tls_budget.as_millis());
                        if let Some(key) = history_key.as_ref() {
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TlsHandshake,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::InvalidConfig,
                            "Failed tls handshake with upstream {} via {}: {}",
                            sni_host,
                            connected_addr,
                            detail
                        ));
                    }
                };

                let handshake_budget = self.timeouts.http_handshake;
                let handshake = HttpServerTimeouts::guard(
                    handshake_budget,
                    hyper::client::conn::http1::handshake(TokioIo::new(tls_stream)),
                )
                .await;
                let (mut sender, conn) = match handshake {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        if let Some(key) = history_key.as_ref() {
                            let detail = e.to_string();
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TunnelOpen,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build https client connection: {}",
                            e
                        ));
                    }
                    Err(()) => {
                        *timed_out = true;
                        let detail = format!(
                            "http handshake timeout after {}ms",
                            handshake_budget.as_millis()
                        );
                        if let Some(key) = history_key.as_ref() {
                            self.tunnel_manager
                                .record_business_failure(
                                    key,
                                    TunnelFailureReason::TunnelOpen,
                                    Some(&detail),
                                )
                                .await;
                        }
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build https client connection: {}",
                            detail
                        ));
                    }
                };

                // Connection establishment succeeded — record reachable
                // with the elapsed RTT before we even attempt the
                // request. send_request failures from here on are
                // upstream app health, not URL reachability (§6.7.2),
                // so they are NOT mirrored back to tunnel_mgr.
                if let Some(key) = history_key.as_ref() {
                    self.tunnel_manager
                        .record_business_success(key, Some(started.elapsed()))
                        .await;
                }
                tokio::spawn(async move {
                    if let Err(e) = conn.with_upgrades().await {
                        debug!("https upstream connection closed with error: {}", e);
                    }
                });

                let _ = host_header;
                let mut req = req_slot
                    .take()
                    .expect("forward_to_candidate: req_slot drained mid-flight");
                let client_upgrade = take_client_upgrade(&mut req);
                let body = req
                    .into_body()
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                    .boxed();
                let mut upstream_req = Request::builder()
                    .method(method)
                    .uri(upstream_origin_uri.as_str())
                    .version(upstream_http_version)
                    .body(body)
                    .map_err(|e| {
                        server_err!(
                            ServerErrorCode::BadRequest,
                            "Failed to build https upstream request: {}",
                            e
                        )
                    })?;
                *upstream_req.headers_mut() = std::mem::take(&mut header);

                let upstream_label = format!("https://{} via {}", sni_host, connected_addr);
                let resp = Self::send_upstream_request(
                    &mut sender,
                    upstream_req,
                    &upstream_label,
                    self.timeouts.response,
                    self.timeouts.request_body_idle,
                    client_upgrade,
                )
                .await?;
                let resp = resp.map(|body| {
                    body.map_err(|e| {
                        ServerError::new(ServerErrorCode::StreamError, format!("{:?}", e))
                    })
                    .boxed()
                });
                Ok(resp)
            }
            _ => {
                // Pre-flight: open the tunnel stream first so a tunnel
                // open failure leaves `req_slot` intact for the caller
                // to retry on another candidate. tunnel_manager itself
                // writes URL history on the underlying open per §6.7.
                let tunnel_url = Url::parse(target_url).map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid forward url {}: {}",
                        target_url,
                        e
                    )
                })?;
                // `tunnel_open_timeout`, when configured, is handed to the
                // tunnel manager as this open's connect budget so the bound
                // lands on the tunnel's low-level connect. The open itself is
                // never wrapped in a timeout: the manager owns the
                // failure-history writeback and a caller-side cut would race
                // it. Without an override the manager's own connect timeout
                // stays the only bound.
                let tunnel_open_timeout = self.timeouts.tunnel_open;
                let tunnel_open = if tunnel_open_timeout.is_zero() {
                    self.tunnel_manager.open_stream_by_url(&tunnel_url).await
                } else {
                    {
                        self.tunnel_manager
                            .open_stream_by_url_with_timeout(&tunnel_url, tunnel_open_timeout)
                            .await
                    }
                };
                let stream = match tunnel_open {
                    Ok(s) => s,
                    Err(e) => {
                        *timed_out = matches!(e, crate::TunnelError::ConnectTimeout(_));
                        if !tunnel_open_timeout.is_zero() {
                            warn!(
                                "open tunnel {} failed within {}ms budget server={}: {}",
                                target_url,
                                tunnel_open_timeout.as_millis(),
                                self.id,
                                e
                            );
                        }
                        return Err(server_err!(
                            ServerErrorCode::TunnelError,
                            "Failed to open tunnel to {}: {}",
                            target_url,
                            e
                        ));
                    }
                };

                let handshake_budget = self.timeouts.http_handshake;
                let handshake = HttpServerTimeouts::guard(
                    handshake_budget,
                    hyper::client::conn::http1::handshake(TokioIo::new(
                        crate::tunnel_connector::TunnelStreamConnection::new(stream),
                    )),
                )
                .await;
                let (mut sender, conn) = match handshake {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build tunnel client connection to {}: {}",
                            target_url,
                            e
                        ));
                    }
                    Err(()) => {
                        *timed_out = true;
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build tunnel client connection to {}: http handshake timeout after {}ms",
                            target_url,
                            handshake_budget.as_millis()
                        ));
                    }
                };
                tokio::spawn(async move {
                    if let Err(e) = conn.with_upgrades().await {
                        debug!("tunnel upstream connection closed with error: {}", e);
                    }
                });

                let _ = version;
                let mut req = req_slot
                    .take()
                    .expect("forward_to_candidate: req_slot drained mid-flight");
                let client_upgrade = take_client_upgrade(&mut req);
                let body = req
                    .into_body()
                    .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                    .boxed();
                let mut upstream_req = Request::builder()
                    .method(method)
                    .uri(client_origin_uri.as_str())
                    .body(body)
                    .map_err(|e| {
                        server_err!(
                            ServerErrorCode::BadRequest,
                            "Failed to build upstream_req: {}",
                            e
                        )
                    })?;
                *upstream_req.headers_mut() = std::mem::take(&mut header);

                let resp = Self::send_upstream_request(
                    &mut sender,
                    upstream_req,
                    target_url,
                    self.timeouts.response,
                    self.timeouts.request_body_idle,
                    client_upgrade,
                )
                .await?;
                let resp = resp.map(|body| {
                    body.map_err(|e| {
                        ServerError::new(ServerErrorCode::StreamError, format!("{:?}", e))
                    })
                    .boxed()
                });
                Ok(resp)
            }
        }
    }

    /// Walk the candidates of a `ForwardPlan`, performing a connection-stage
    /// probe on each (TCP connect / TLS handshake / tunnel open) and
    /// forwarding the request through the first reachable candidate.
    ///
    /// Stage 2 (§6.3): connection-stage failure → next candidate.
    /// Stage 3 (§6.3 + §8 阶段3): when the policy enables HTTP-status retry
    /// (`http_5xx`, `http_502`, etc.), the request body is buffered up to
    /// `policy.max_body_buffer_bytes` and replayed against the next
    /// candidate. Buffering is suppressed for non-idempotent methods
    /// unless the policy explicitly opts in via `non_idempotent`. If the
    /// body exceeds the buffer cap we fall back to "send once" semantics
    /// for the chosen candidate so an oversized POST doesn't quietly
    /// behave differently — the caller sees the upstream's actual
    /// response.
    /// Stage 4 (§8 阶段4): when `plan.balance == LeastTime` we ask
    /// tunnel_mgr for an RTT-sorted candidate order before iterating.
    async fn handle_forward_group_upstream(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        plan: &ForwardPlan,
        info: &StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        // Stage 4: RTT-aware reordering before iteration.
        let mut plan_local;
        let plan: &ForwardPlan = if matches!(plan.balance, BalanceMethod::LeastTime) {
            plan_local = plan.clone();
            apply_least_time_via_tunnel_mgr(&mut plan_local, &self.tunnel_manager).await;
            &plan_local
        } else {
            plan
        };

        let policy = &plan.next_upstream;

        // Stage 3: decide whether HTTP-status retry is possible for
        // this request. Conditions:
        //   - policy enables some HTTP status condition,
        //   - tries > 1,
        //   - method is idempotent OR policy explicitly opted in via
        //     `non_idempotent`,
        //   - max_body_buffer_bytes > 0.
        let method_class = HttpMethodClass::classify(req.method().as_str());
        let method_replay_allowed = method_class.is_idempotent() || policy.allow_non_idempotent();
        // Upgrade requests (WebSocket) must keep their `OnUpgrade`
        // extension, which the status-retry path drops when it clones the
        // request parts. They also have no replayable body, so route them
        // through connect-only retry.
        let http_status_retry_armed = policy.is_enabled()
            && policy.any_http_status()
            && method_replay_allowed
            && policy.max_body_buffer_bytes > 0
            && !is_upgrade_request(req.headers());

        if http_status_retry_armed {
            return self
                .handle_forward_group_with_status_retry(req, plan, info)
                .await;
        }

        // Stage 2 path: connection-stage retry only, body forwarded
        // once after probing the chosen candidate.
        self.handle_forward_group_connect_only(req, plan, info)
            .await
    }

    /// Connection-stage retry only (§6.3). The body is sent only after
    /// `forward_to_candidate` confirms the connection is up; failures
    /// before that point leave `req_slot` populated so we can retry on
    /// the next candidate. Once a candidate has consumed the body we
    /// surface its result without further retry.
    async fn handle_forward_group_connect_only(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        plan: &ForwardPlan,
        info: &StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let registry = ForwardFailureRegistry::global();
        let group_key = plan.failure_state_key();
        let policy = &plan.next_upstream;
        let candidate_count = plan.candidates.len();
        let max_attempts = if !policy.is_enabled() {
            candidate_count.min(1).max(1)
        } else if policy.tries == 0 {
            candidate_count
        } else {
            (policy.tries as usize).min(candidate_count)
        };
        let deadline = policy.timeout.map(|d| std::time::Instant::now() + d);

        let mut last_err: Option<ServerError> = None;
        let mut req_slot = Some(req);

        for (idx, candidate) in plan.candidates.iter().enumerate() {
            if idx >= max_attempts {
                break;
            }
            if req_slot.is_none() {
                // Body already consumed by a prior candidate but the
                // upstream-side failure was non-retryable. Surface what
                // we have rather than loop without a request.
                break;
            }
            if let Some(d) = deadline {
                if std::time::Instant::now() >= d {
                    last_err.get_or_insert_with(|| {
                        server_err!(
                            ServerErrorCode::TunnelError,
                            "forward-group {} next_upstream timeout exceeded before idx={}",
                            group_key,
                            idx
                        )
                    });
                    break;
                }
            }

            let mut stage_timed_out = false;
            let attempt_fut = self.forward_to_candidate(
                &mut req_slot,
                &candidate.url,
                info,
                &mut stage_timed_out,
            );
            let (attempt_res, attempt_cond) = match deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(std::time::Instant::now());
                    match timeout(remaining, attempt_fut).await {
                        Ok(r) => (
                            r,
                            if stage_timed_out {
                                NextUpstreamCondition::Timeout
                            } else {
                                NextUpstreamCondition::Error
                            },
                        ),
                        Err(_) => (
                            Err(server_err!(
                                ServerErrorCode::TunnelError,
                                "forward-group {} forward to {} timed out (next_upstream budget {}ms)",
                                group_key,
                                candidate.url,
                                policy.timeout.unwrap_or_default().as_millis()
                            )),
                            NextUpstreamCondition::Timeout,
                        ),
                    }
                }
                None => {
                    let result = attempt_fut.await;
                    (
                        result,
                        if stage_timed_out {
                            NextUpstreamCondition::Timeout
                        } else {
                            NextUpstreamCondition::Error
                        },
                    )
                }
            };
            match attempt_res {
                Ok(resp) => {
                    registry.record_success(&group_key, &candidate.url);
                    log::debug!(
                        "forward-group {}: http selected candidate idx={} url={}",
                        group_key,
                        idx,
                        candidate.url
                    );
                    return Ok(resp);
                }
                Err(e) => {
                    log::debug!(
                        "forward-group {}: http candidate {} (idx {}) failed: {}",
                        group_key,
                        candidate.url,
                        idx,
                        e
                    );
                    registry.record_failure(
                        &group_key,
                        &candidate.url,
                        candidate.max_fails,
                        candidate.fail_timeout,
                    );
                    last_err = Some(e);
                    if req_slot.is_none() {
                        // Body was consumed before/during this attempt;
                        // we cannot replay on another candidate.
                        break;
                    }
                    if !policy.is_enabled()
                        || !policy.allows(attempt_cond)
                        || idx + 1 >= max_attempts
                    {
                        break;
                    }
                    continue;
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            server_err!(
                ServerErrorCode::TunnelError,
                "forward-group {} exhausted candidates",
                group_key
            )
        }))
    }

    /// Status-aware retry. Buffers the body up to
    /// `policy.max_body_buffer_bytes`, then walks candidates until one
    /// returns a non-retryable status. Connection-stage failures and
    /// matching upstream HTTP statuses both consume an attempt.
    async fn handle_forward_group_with_status_retry(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        plan: &ForwardPlan,
        info: &StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let registry = ForwardFailureRegistry::global();
        let group_key = plan.failure_state_key();
        let policy = &plan.next_upstream;
        let candidate_count = plan.candidates.len();
        let max_attempts = if !policy.is_enabled() {
            candidate_count.min(1).max(1)
        } else if policy.tries == 0 {
            candidate_count
        } else {
            (policy.tries as usize).min(candidate_count)
        };

        let (req_parts, body) = req.into_parts();
        let buffered_body = match Self::buffer_body(
            body,
            policy.max_body_buffer_bytes,
            self.timeouts.request_body_idle,
        )
        .await?
        {
            Some(b) => b,
            None => {
                // Body exceeded the configured cap. We can no longer
                // safely replay; degrade to the connect-only path with
                // a placeholder empty body — we already consumed the
                // original. To avoid silently dropping the body we
                // surface a 413-style error so callers notice this is a
                // configuration issue (cap too small), not a black
                // hole.
                log::warn!(
                    "forward-group {}: body exceeded max_body_buffer_bytes={}, status-retry disabled",
                    group_key,
                    policy.max_body_buffer_bytes
                );
                return Err(server_err!(
                    ServerErrorCode::BadRequest,
                    "request body exceeded forward group max_body_buffer_bytes={}",
                    policy.max_body_buffer_bytes
                ));
            }
        };

        let mut last_err: Option<ServerError> = None;
        let mut last_status_resp: Option<http::Response<BoxBody<Bytes, ServerError>>> = None;
        let deadline = policy.timeout.map(|d| std::time::Instant::now() + d);

        for (idx, candidate) in plan.candidates.iter().enumerate() {
            if idx >= max_attempts {
                break;
            }
            if let Some(d) = deadline {
                if std::time::Instant::now() >= d {
                    last_err.get_or_insert_with(|| {
                        server_err!(
                            ServerErrorCode::TunnelError,
                            "forward-group {} next_upstream timeout exceeded before idx={}",
                            group_key,
                            idx
                        )
                    });
                    break;
                }
            }
            let body = Self::full_body(buffered_body.clone());
            let mut attempt_req = http::Request::from_parts(req_parts.clone(), body);
            Self::set_content_length(&mut attempt_req);
            let mut req_slot = Some(attempt_req);

            let mut stage_timed_out = false;
            let attempt_fut = self.forward_to_candidate(
                &mut req_slot,
                &candidate.url,
                info,
                &mut stage_timed_out,
            );
            let (attempt_res, attempt_cond) = match deadline {
                Some(d) => {
                    let remaining = d.saturating_duration_since(std::time::Instant::now());
                    match timeout(remaining, attempt_fut).await {
                        Ok(r) => (
                            r,
                            if stage_timed_out {
                                NextUpstreamCondition::Timeout
                            } else {
                                NextUpstreamCondition::Error
                            },
                        ),
                        Err(_) => (
                            Err(server_err!(
                                ServerErrorCode::TunnelError,
                                "forward-group {} forward to {} timed out (next_upstream budget {}ms)",
                                group_key,
                                candidate.url,
                                policy.timeout.unwrap_or_default().as_millis()
                            )),
                            NextUpstreamCondition::Timeout,
                        ),
                    }
                }
                None => {
                    let result = attempt_fut.await;
                    (
                        result,
                        if stage_timed_out {
                            NextUpstreamCondition::Timeout
                        } else {
                            NextUpstreamCondition::Error
                        },
                    )
                }
            };
            match attempt_res {
                Ok(r) => {
                    let status = r.status().as_u16();
                    if policy.matches_http_status(status) && idx + 1 < max_attempts {
                        log::debug!(
                            "forward-group {}: candidate {} returned {}, retrying next candidate",
                            group_key,
                            candidate.url,
                            status
                        );
                        registry.record_failure(
                            &group_key,
                            &candidate.url,
                            candidate.max_fails,
                            candidate.fail_timeout,
                        );
                        last_status_resp = Some(r);
                        continue;
                    }
                    registry.record_success(&group_key, &candidate.url);
                    log::debug!(
                        "forward-group {}: http selected candidate idx={} url={} (status-retry armed)",
                        group_key,
                        idx,
                        candidate.url
                    );
                    return Ok(r);
                }
                Err(e) => {
                    log::debug!(
                        "forward-group {}: candidate {} request failed: {}",
                        group_key,
                        candidate.url,
                        e
                    );
                    registry.record_failure(
                        &group_key,
                        &candidate.url,
                        candidate.max_fails,
                        candidate.fail_timeout,
                    );
                    last_err = Some(e);
                    if !policy.allows(attempt_cond) || idx + 1 >= max_attempts {
                        break;
                    }
                    continue;
                }
            }
        }

        if let Some(r) = last_status_resp {
            return Ok(r);
        }

        Err(last_err.unwrap_or_else(|| {
            server_err!(
                ServerErrorCode::TunnelError,
                "forward-group {} exhausted candidates",
                group_key
            )
        }))
    }

    /// Buffer at most `cap` bytes of the request body. Returns
    /// `Ok(Some(bytes))` if the body fit within the cap, `Ok(None)`
    /// if it exceeded the cap (in which case retry is no longer safe
    /// for this request).
    ///
    /// `idle_budget` bounds the gap *between two successive body chunks*
    /// rather than the whole read: the size of a request body and the time a
    /// healthy upload needs are both unknown, so only a client that stops
    /// sending is cut off. Bytes beyond `cap` are still drained (so the
    /// connection stays usable for the error response) but not kept.
    async fn buffer_body(
        mut body: BoxBody<Bytes, ServerError>,
        cap: u64,
        idle_budget: Duration,
    ) -> ServerResult<Option<Bytes>> {
        let cap = cap as usize;
        let mut buffered: Vec<u8> = Vec::new();
        let mut exceeded = false;
        loop {
            match HttpServerTimeouts::guard(idle_budget, body.frame()).await {
                Ok(None) => break,
                Ok(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        // Trailer frames are not part of the payload.
                        continue;
                    };
                    if exceeded {
                        continue;
                    }
                    if buffered.len() + data.len() > cap {
                        exceeded = true;
                        buffered = Vec::new();
                    } else {
                        buffered.extend_from_slice(&data);
                    }
                }
                Ok(Some(Err(e))) => {
                    return Err(server_err!(
                        ServerErrorCode::StreamError,
                        "buffering request body failed: {:?}",
                        e
                    ));
                }
                Err(()) => {
                    warn!(
                        "request body idle for {}ms while buffering",
                        idle_budget.as_millis()
                    );
                    return Err(server_err!(
                        ServerErrorCode::BodyIdleTimeout,
                        "buffering request body failed: no data for {}ms",
                        idle_budget.as_millis()
                    ));
                }
            }
        }
        if exceeded {
            return Ok(None);
        }
        Ok(Some(Bytes::from(buffered)))
    }

    fn full_body(bytes: Bytes) -> BoxBody<Bytes, ServerError> {
        Full::new(bytes).map_err(|e| match e {}).boxed()
    }

    fn set_content_length(req: &mut http::Request<BoxBody<Bytes, ServerError>>) {
        use hyper::body::Body;
        let len = req.body().size_hint().exact().unwrap_or(0);
        if let Ok(v) = http::HeaderValue::from_str(&len.to_string()) {
            req.headers_mut().insert(http::header::CONTENT_LENGTH, v);
        }
        // Replayable bodies can't keep Transfer-Encoding: chunked.
        req.headers_mut().remove(http::header::TRANSFER_ENCODING);
    }

    fn parse_redirect_status_code(status: Option<&str>) -> ServerResult<StatusCode> {
        let status_code = match status {
            Some(status) => {
                let code = status.parse::<u16>().map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid redirect status code: {}, {}",
                        status,
                        e
                    )
                })?;
                StatusCode::from_u16(code).map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid redirect status code: {}, {}",
                        code,
                        e
                    )
                })?
            }
            None => StatusCode::FOUND,
        };

        match status_code {
            StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT => Ok(status_code),
            _ => Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid redirect status code: {}, supported values are 301, 302, 303, 307, 308",
                status_code.as_u16()
            )),
        }
    }

    fn build_redirect_response(
        &self,
        location: &str,
        status: StatusCode,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let response = http::Response::builder()
            .status(status)
            .header(http::header::LOCATION, location)
            .body(Full::new(Bytes::new()).map_err(|e| match e {}).boxed())
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "Failed to build redirect response: {}",
                    e
                )
            })?;
        Ok(response)
    }

    fn parse_error_status_code(status: &str) -> ServerResult<StatusCode> {
        let code = status.parse::<u16>().map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid error status code: {}, {}",
                status,
                e
            )
        })?;
        if !(400..=599).contains(&code) {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid error status code: {}, supported range is 400..=599",
                code
            ));
        }
        StatusCode::from_u16(code).map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid error status code: {}, {}",
                code,
                e
            )
        })
    }

    fn build_error_response(
        &self,
        status: StatusCode,
        message: Option<&str>,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let body = message.unwrap_or("");
        let response = http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(
                Full::new(Bytes::from(body.to_string()))
                    .map_err(|e| match e {})
                    .boxed(),
            )
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "Failed to build error response: {}",
                    e
                )
            })?;
        Ok(response)
    }

    /// Resolve the source variables for one request: stream info first, then
    /// forwarded headers when (and only when) the direct previous hop is a
    /// trusted upstream and no stronger mechanism already restored a source.
    fn resolve_request_sources(
        &self,
        info: &StreamInfo,
        headers: &http::HeaderMap,
    ) -> RequestSourceInfo {
        let mut sources = RequestSourceInfo::from_stream_info(info);
        if self.trusted_upstreams.is_empty() {
            return sources;
        }
        if sources.real_source_addr.is_some() {
            // PROXY protocol / tunnel identity already restored the source;
            // that mechanism outranks forwarded headers.
            return sources;
        }
        let direct_hop = sources
            .conn_source_ip
            .as_deref()
            .or(sources.source_ip.as_deref());
        let Some(direct_hop_ip) = direct_hop.and_then(|ip| ip.parse::<IpAddr>().ok()) else {
            return sources;
        };
        if !self
            .trusted_upstreams
            .iter()
            .any(|m| m.matches(&direct_hop_ip))
        {
            return sources;
        }
        if let Some(real) = resolve_trusted_forwarded_source(headers, &self.trusted_upstreams) {
            sources.set_real_source(&real);
        }
        sources
    }

    async fn create_source_env_vars(
        global_env: &EnvRef,
        sources: &RequestSourceInfo,
    ) -> ServerResult<()> {
        for (name, value) in [
            ("REQ_remote_ip", sources.source_ip.as_ref()),
            ("REQ_remote_port", sources.source_port.as_ref()),
            ("REQ_conn_remote_ip", sources.conn_source_ip.as_ref()),
            ("REQ_conn_remote_port", sources.conn_source_port.as_ref()),
            ("REQ_real_remote_ip", sources.real_source_ip.as_ref()),
            ("REQ_real_remote_port", sources.real_source_port.as_ref()),
        ] {
            if let Some(value) = value {
                global_env
                    .create(name, CollectionValue::String(value.clone()))
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
            }
        }
        Ok(())
    }

    // Post-hook rules:
    // - post_hook_point is optional; when absent, response is returned as-is.
    // - RESP is a header-only map (no status/version keys).
    // - Post chain control results are ignored; only header mutations are applied.
    async fn apply_post_chain(
        &self,
        resp: http::Response<BoxBody<Bytes, ServerError>>,
        info: Option<&StreamInfo>,
        sources: Option<&RequestSourceInfo>,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let post_executor = match &self.post_executor {
            Some(executor) => executor.lock().unwrap().fork(),
            None => return Ok(resp),
        };

        let resp_map = HttpResponseHeaderMap::new(resp);
        let global_env = post_executor.global_env();
        if let Some(sources) = sources {
            Self::create_source_env_vars(global_env, sources).await?;
        }
        if let Some(info) = info {
            if let Some(dst_addr) = info.dst_addr.as_ref() {
                if let Ok(socket_addr) = dst_addr.parse::<SocketAddr>() {
                    global_env
                        .create(
                            "REQ_target_ip",
                            CollectionValue::String(socket_addr.ip().to_string()),
                        )
                        .await
                        .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
                    global_env
                        .create(
                            "REQ_target_port",
                            CollectionValue::String(socket_addr.port().to_string()),
                        )
                        .await
                        .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
                }
            }
            if let Some(source_mac) = info.source_mac.as_ref() {
                global_env
                    .create(
                        "REQ_source_mac",
                        CollectionValue::String(source_mac.to_string()),
                    )
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
            }
            if let Some(source_hostname) = info.source_hostname.as_ref() {
                global_env
                    .create(
                        "REQ_source_hostname",
                        CollectionValue::String(source_hostname.to_string()),
                    )
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
            }
            if let Some(source_online_secs) = info.source_online_secs.as_ref() {
                global_env
                    .create(
                        "REQ_source_online_secs",
                        CollectionValue::String(source_online_secs.to_string()),
                    )
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
            }
        }
        resp_map
            .register_visitors(&global_env)
            .await
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;

        // Process-chain execution is intentionally unbounded; see
        // `HttpServerTimeouts`.
        let ret = post_executor
            .execute_lib()
            .await
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
        if ret.is_control() {
            debug!(
                "post_hook_point control result ignored hook_point={} final_value={:?}",
                self.id,
                ret.value(),
            );
        }

        let resp = resp_map
            .into_response()
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
        Ok(resp)
    }

    async fn apply_post_chain_result(
        &self,
        resp: ServerResult<http::Response<BoxBody<Bytes, ServerError>>>,
        req_info: &CompressionRequestInfo,
        info: Option<&StreamInfo>,
        sources: Option<&RequestSourceInfo>,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        match resp {
            Ok(resp) => {
                let resp = self.apply_post_chain(resp, info, sources).await?;
                apply_response_compression(resp, req_info, &self.compression)
            }
            Err(err) => Err(err),
        }
    }
}

/// True when the request asks for an HTTP/1.1 protocol upgrade
/// (`Connection: upgrade` plus an `Upgrade:` header), e.g. a WebSocket
/// handshake. `wss://` is exactly this after TLS termination.
fn is_upgrade_request(headers: &http::HeaderMap) -> bool {
    let wants_upgrade = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    wants_upgrade && headers.contains_key(http::header::UPGRADE)
}

/// Take the client-side `OnUpgrade` handle off an upgrade request. hyper
/// stores it in the request extensions when the inbound connection was
/// served with upgrades enabled; the handle resolves once our 101 has been
/// written back to the client. Returns `None` for ordinary requests.
fn take_client_upgrade(
    req: &mut http::Request<BoxBody<Bytes, ServerError>>,
) -> Option<hyper::upgrade::OnUpgrade> {
    if !is_upgrade_request(req.headers()) {
        return None;
    }
    req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>()
}

/// Bridge the client's upgraded connection with the upstream's upgraded
/// connection until either side closes.
async fn relay_upgraded_connection(
    client: hyper::upgrade::OnUpgrade,
    upstream: hyper::upgrade::OnUpgrade,
    target: String,
) {
    let (client, upstream) = tokio::join!(client, upstream);
    let mut client = match client {
        Ok(io) => TokioIo::new(io),
        Err(e) => {
            log::warn!("client upgrade failed while relaying to {}: {}", target, e);
            return;
        }
    };
    let mut upstream = match upstream {
        Ok(io) => TokioIo::new(io),
        Err(e) => {
            log::warn!("upstream upgrade failed for {}: {}", target, e);
            return;
        }
    };
    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok((to_upstream, to_client)) => log::debug!(
            "upgraded connection to {} closed: {} bytes to upstream, {} bytes to client",
            target,
            to_upstream,
            to_client
        ),
        Err(e) => log::debug!("upgraded connection to {} ended with error: {}", target, e),
    }
}

/// When the upstream answered 101 Switching Protocols, detach both upgraded
/// connections and spawn the relay. The 101 itself is still returned to the
/// client as a normal response; hyper completes the client upgrade once it
/// has been written.
fn spawn_upgrade_relay_if_switching(
    resp: &mut http::Response<hyper::body::Incoming>,
    client_upgrade: Option<hyper::upgrade::OnUpgrade>,
    target: &str,
) {
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        return;
    }
    match client_upgrade {
        Some(client_upgrade) => {
            let upstream_upgrade = hyper::upgrade::on(resp);
            log::debug!(
                "upstream {} switching protocols, relaying upgraded connection",
                target
            );
            tokio::spawn(relay_upgraded_connection(
                client_upgrade,
                upstream_upgrade,
                target.to_string(),
            ));
        }
        None => log::warn!(
            "upstream {} answered 101 but the client did not request an upgrade",
            target
        ),
    }
}

impl ProcessChainHttpServer {
    /// Everything one request does. Every per-stage budget inside is applied
    /// to a third-party socket/handshake call; nothing wraps this entry point
    /// in a timeout.
    async fn serve_request_inner(
        &self,
        mut req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        Self::normalize_multiplexed_request(&mut req);
        let dispatch = is_dispatch(&req);
        let dispatch_target = dispatch_target(&req).unwrap_or_default();
        let dispatch_credentials: Vec<_> = req
            .headers()
            .iter()
            .filter(|(key, _)| replay_header(key.as_str()))
            .filter_map(|(key, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|v| (key.to_string(), v.to_string()))
            })
            .collect();
        let received_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let req_info = CompressionRequestInfo::from_request(&req);
        let sources = self.resolve_request_sources(&info, req.headers());
        let mut req = match apply_request_decompression(req, &self.compression) {
            Ok(req) => req,
            Err(err) => {
                let mut response = http::Response::new(
                    Full::new(Bytes::from(err.msg().to_string()))
                        .map_err(|e| match e {})
                        .boxed(),
                );
                *response.status_mut() = StatusCode::BAD_REQUEST;
                return self
                    .apply_post_chain_result(Ok(response), &req_info, Some(&info), Some(&sources))
                    .await;
            }
        };

        // Capture request meta early so we can log it even if the process chain
        // decides to drop/reject without forwarding the request.
        let req_method = req.method().to_string();
        let req_host = req
            .headers()
            .get("host")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("none")
            .to_string();
        let req_uri = loggable_url(&req.uri().to_string());
        let req_remote = info.src_addr.as_deref().unwrap_or("unknown").to_string();
        let req_version = Self::request_version(req.version());
        let req_user_agent = Self::request_header_value(&req, "user-agent").to_string();
        let req_referer = loggable_url(Self::request_header_value(&req, "referer"));
        let req_x_forwarded_for = Self::request_header_value(&req, "x-forwarded-for").to_string();

        info!(
            "{} - - \"{} {} {}\" host=\"{}\" ua=\"{}\" referer=\"{}\" xff=\"{}\" server=\"{}\"",
            req_remote,
            req_method,
            req_uri,
            req_version,
            req_host,
            req_user_agent,
            req_referer,
            req_x_forwarded_for,
            self.id,
        );

        let mut process_chain_vars = HttpRequestProcessChainVars::default();
        let executor = { self.executor.lock().unwrap().fork() };

        let global_env = executor.global_env();
        process_chain_vars.req_remote_ip = sources.source_ip.clone();
        process_chain_vars.req_remote_port = sources.source_port.clone();
        process_chain_vars.req_conn_remote_ip = sources.conn_source_ip.clone();
        process_chain_vars.req_conn_remote_port = sources.conn_source_port.clone();
        process_chain_vars.req_real_remote_ip = sources.real_source_ip.clone();
        process_chain_vars.req_real_remote_port = sources.real_source_port.clone();
        Self::create_source_env_vars(global_env, &sources).await?;
        req.extensions_mut().insert(process_chain_vars);
        let req_map = HttpRequestHeaderMap::new_with_sources(req, sources.clone());
        if let Some(dst_addr) = info.dst_addr.as_ref() {
            if let Ok(socket_addr) = dst_addr.parse::<SocketAddr>() {
                global_env
                    .create(
                        "REQ_target_ip",
                        CollectionValue::String(socket_addr.ip().to_string()),
                    )
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
                global_env
                    .create(
                        "REQ_target_port",
                        CollectionValue::String(socket_addr.port().to_string()),
                    )
                    .await
                    .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
            }
        }
        if let Some(source_mac) = info.source_mac.as_ref() {
            global_env
                .create(
                    "REQ_source_mac",
                    CollectionValue::String(source_mac.to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
        }
        if let Some(source_hostname) = info.source_hostname.as_ref() {
            global_env
                .create(
                    "REQ_source_hostname",
                    CollectionValue::String(source_hostname.to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
        }
        if let Some(source_online_secs) = info.source_online_secs.as_ref() {
            global_env
                .create(
                    "REQ_source_online_secs",
                    CollectionValue::String(source_online_secs.to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;
        }
        req_map
            .register_visitors(&global_env)
            .await
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{}", e))?;

        let auth_env = global_env.clone();
        // Process-chain execution is intentionally unbounded; see
        // `HttpServerTimeouts`.
        let ret = executor.execute_lib().await;
        let verified_principal = auth_env
            .get("AUTH_principal")
            .await
            .ok()
            .flatten()
            .and_then(|v| v.try_as_str().ok().map(str::to_string));
        drop(auth_env);
        let ret = match ret {
            Ok(ret) => ret,
            Err(_) if dispatch => {
                return Ok(dispatch_rejected(
                    StatusCode::BAD_GATEWAY,
                    &dispatch_target,
                    "routing-failed",
                ));
            }
            Err(e) => {
                return Err(server_err!(ServerErrorCode::ProcessChainError, "{}", e));
            }
        };

        if ret.is_control() {
            if ret.is_drop() {
                if dispatch {
                    return self
                        .apply_post_chain_result(
                            Ok(dispatch_rejected(
                                StatusCode::FORBIDDEN,
                                &dispatch_target,
                                "dropped",
                            )),
                            &req_info,
                            Some(&info),
                            Some(&sources),
                        )
                        .await;
                }
                debug!("Request dropped by the process chain");
                let response = http::Response::new(
                    Full::new(Bytes::from("Request dropped"))
                        .map_err(|e| match e {})
                        .boxed(),
                );
                return self
                    .apply_post_chain_result(Ok(response), &req_info, Some(&info), Some(&sources))
                    .await;
            } else if ret.is_reject() {
                if dispatch {
                    return self
                        .apply_post_chain_result(
                            Ok(dispatch_rejected(
                                StatusCode::FORBIDDEN,
                                &dispatch_target,
                                "policy-denied",
                            )),
                            &req_info,
                            Some(&info),
                            Some(&sources),
                        )
                        .await;
                }
                debug!(
                    "process_chain_reject server={} remote={} method={} host={} uri={}",
                    self.id, req_remote, req_method, req_host, req_uri,
                );
                let mut response =
                    http::Response::new(Full::new(Bytes::new()).map_err(|e| match e {}).boxed());
                *response.status_mut() = StatusCode::FORBIDDEN;
                return self
                    .apply_post_chain_result(Ok(response), &req_info, Some(&info), Some(&sources))
                    .await;
            }
            if let Some(CommandControl::Error(ret)) = ret.as_control() {
                if dispatch {
                    return self
                        .apply_post_chain_result(
                            Ok(dispatch_rejected(
                                StatusCode::BAD_GATEWAY,
                                &dispatch_target,
                                "routing-failed",
                            )),
                            &req_info,
                            Some(&info),
                            Some(&sources),
                        )
                        .await;
                }
                debug!(
                    "process_chain_error server={} remote={} method={} host={} uri={} message={}",
                    self.id, req_remote, req_method, req_host, req_uri, ret.value,
                );
                let mut response = http::Response::new(
                    Full::new(Bytes::from(ret.value.to_string()))
                        .map_err(|e| match e {})
                        .boxed(),
                );
                *response.status_mut() = StatusCode::BAD_GATEWAY;
                return self
                    .apply_post_chain_result(Ok(response), &req_info, Some(&info), Some(&sources))
                    .await;
            }
            if let Some(CommandControl::Return(ret)) = ret.as_control() {
                let value = if let CollectionValue::String(value) = &(ret.value) {
                    value
                } else {
                    log::error!(
                        "process chain return is not string: {}",
                        ret.value.get_type()
                    );
                    let mut response = http::Response::new(
                        Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
                    );
                    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    return self
                        .apply_post_chain_result(
                            Ok(response),
                            &req_info,
                            Some(&info),
                            Some(&sources),
                        )
                        .await;
                };
                if let Some(list) = shlex::split(value.as_str()) {
                    if list.is_empty() {
                        log::error!("process chain return is empty");
                        let mut response = http::Response::new(
                            Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
                        );
                        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        return self
                            .apply_post_chain_result(
                                Ok(response),
                                &req_info,
                                Some(&info),
                                Some(&sources),
                            )
                            .await;
                    }

                    let cmd = list[0].as_str();
                    match cmd {
                        "server" => {
                            if list.len() < 2 {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid server command"
                                ));
                            }

                            let server_id = list[1].as_str();
                            let mut post_req = req_map.into_request().map_err(|e| {
                                server_err!(ServerErrorCode::ProcessChainError, "{}", e)
                            })?;
                            if let Some(principal) = verified_principal {
                                post_req.extensions_mut().insert(VerifiedDispatchContext {
                                    principal,
                                    target: dispatch_target.clone(),
                                    credentials: dispatch_credentials,
                                    received_at_ms,
                                    ingress: self.id.clone(),
                                });
                            }

                            if let Some(server_mgr) = self.server_mgr.upgrade() {
                                if let Some(service) = server_mgr.get_http_server(server_id) {
                                    let resp = service.serve_request(post_req, info.clone()).await;
                                    return self
                                        .apply_post_chain_result(
                                            resp,
                                            &req_info,
                                            Some(&info),
                                            Some(&sources),
                                        )
                                        .await;
                                }
                                log::error!(
                                    "server={} host={} uri={}: no http server {}",
                                    self.id,
                                    req_host,
                                    req_uri,
                                    server_id
                                );
                            } else {
                                log::error!("server manager is unavailable");
                            }
                            let response = if dispatch {
                                dispatch_rejected(
                                    StatusCode::BAD_GATEWAY,
                                    &dispatch_target,
                                    "routing-failed",
                                )
                            } else {
                                let mut response = http::Response::new(
                                    Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
                                );
                                *response.status_mut() = StatusCode::BAD_GATEWAY;
                                response
                            };
                            return self
                                .apply_post_chain_result(
                                    Ok(response),
                                    &req_info,
                                    Some(&info),
                                    Some(&sources),
                                )
                                .await;
                        }
                        "forward" => {
                            if list.len() < 2 {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid forward command"
                                ));
                            }
                            let target_url = list[1].as_str();
                            let post_req = req_map.into_request().map_err(|e| {
                                server_err!(ServerErrorCode::ProcessChainError, "{}", e)
                            })?;
                            let resp = self
                                .handle_forward_upstream(post_req, target_url, &info)
                                .await;
                            return self
                                .apply_post_chain_result(
                                    resp,
                                    &req_info,
                                    Some(&info),
                                    Some(&sources),
                                )
                                .await;
                        }
                        "forward-group" => {
                            if list.len() < 2 {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid forward-group command"
                                ));
                            }
                            let plan = ForwardPlan::decode(list[1].as_str()).map_err(|e| {
                                server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid forward plan: {}",
                                    e
                                )
                            })?;
                            let post_req = req_map.into_request().map_err(|e| {
                                server_err!(ServerErrorCode::ProcessChainError, "{}", e)
                            })?;
                            let resp = self
                                .handle_forward_group_upstream(post_req, &plan, &info)
                                .await;
                            return self
                                .apply_post_chain_result(
                                    resp,
                                    &req_info,
                                    Some(&info),
                                    Some(&sources),
                                )
                                .await;
                        }
                        "redirect" => {
                            if list.len() < 2 || list.len() > 3 {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid redirect command"
                                ));
                            }

                            let location = list[1].as_str();
                            if location.is_empty() {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid redirect command"
                                ));
                            }
                            let status =
                                Self::parse_redirect_status_code(list.get(2).map(|v| v.as_str()))?;
                            let resp = self.build_redirect_response(location, status)?;
                            return self
                                .apply_post_chain_result(
                                    Ok(resp),
                                    &req_info,
                                    Some(&info),
                                    Some(&sources),
                                )
                                .await;
                        }
                        "error" => {
                            if list.len() < 2 || list.len() > 3 {
                                return Err(server_err!(
                                    ServerErrorCode::InvalidConfig,
                                    "invalid error command"
                                ));
                            }
                            let status = Self::parse_error_status_code(list[1].as_str())?;
                            let message = list.get(2).map(|v| v.as_str());
                            let resp = if dispatch {
                                dispatch_rejected(
                                    status,
                                    &dispatch_target,
                                    message.unwrap_or("request-rejected"),
                                )
                            } else {
                                self.build_error_response(status, message)?
                            };
                            return self
                                .apply_post_chain_result(
                                    Ok(resp),
                                    &req_info,
                                    Some(&info),
                                    Some(&sources),
                                )
                                .await;
                        }
                        _ => {
                            log::error!("unknown command: {}", cmd);
                        }
                    }
                }
            }
        } else {
            // Log only the non-control (normal) outcome.
            // A normal value like "false" often means no routing rule matched.
            debug!(
                "process_chain_decision hook_point={} final_result_kind=normal final_value={:?}",
                self.id,
                ret.value(),
            );
        }
        let mut response =
            http::Response::new(Full::new(Bytes::new()).map_err(|e| match e {}).boxed());
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        if dispatch {
            response = dispatch_rejected(StatusCode::NOT_FOUND, &dispatch_target, "no-handler");
        }
        self.apply_post_chain_result(Ok(response), &req_info, Some(&info), Some(&sources))
            .await
    }
}

#[async_trait::async_trait]
impl HttpServer for ProcessChainHttpServer {
    /// Entry point of one request. The per-stage budgets (DNS / connect /
    /// TLS / HTTP handshake / tunnel open / response head / request body)
    /// are enforced in `serve_request_inner`, each on the third-party
    /// socket/handshake call it bounds. Process-chain execution and the
    /// request as a whole stay unbounded: this crate never wraps one of its
    /// own entry points in a timeout.
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        self.serve_request_inner(req, info).await
    }

    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> Version {
        self.version
    }

    fn http3_port(&self) -> Option<u16> {
        self.h3_port
    }
}

fn default_gzip_min_length() -> u64 {
    20
}

fn default_gzip_comp_level() -> u32 {
    1
}

fn default_gzip_http_version() -> String {
    "1.1".to_string()
}

fn default_brotli_min_length() -> u64 {
    20
}

fn default_brotli_comp_level() -> u32 {
    4
}

fn clamp_gzip_comp_level(level: u32) -> u32 {
    level.clamp(1, 9)
}

fn clamp_brotli_comp_level(level: u32) -> u32 {
    level.clamp(0, 11)
}

fn normalize_content_types(types: &[String]) -> Vec<String> {
    types
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect()
}

fn parse_gzip_http_version(value: &str) -> ServerResult<Version> {
    match value.trim().to_ascii_uppercase().as_str() {
        "1.0" | "HTTP/1.0" => Ok(Version::HTTP_10),
        "1.1" | "HTTP/1.1" => Ok(Version::HTTP_11),
        "2" | "2.0" | "HTTP/2" => Ok(Version::HTTP_2),
        "3" | "3.0" | "HTTP/3" => Ok(Version::HTTP_3),
        _ => Err(server_err!(
            ServerErrorCode::InvalidConfig,
            "invalid gzip_http_version: {}",
            value
        )),
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ProcessChainHttpServerConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h3_port: Option<u16>,
    pub hook_point: ProcessChainConfigs,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_hook_point: Option<ProcessChainConfigs>,
    /// Upstream IPs/CIDRs whose `X-Forwarded-For` / `X-Real-IP` headers may be
    /// converted into `real_source_*`. Empty (default) means forwarded headers
    /// from any peer are treated as plain input data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_upstreams: Vec<String>,
    #[serde(default)]
    pub gzip: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gzip_types: Vec<String>,
    #[serde(default = "default_gzip_min_length")]
    pub gzip_min_length: u64,
    #[serde(default = "default_gzip_comp_level")]
    pub gzip_comp_level: u32,
    #[serde(default = "default_gzip_http_version")]
    pub gzip_http_version: String,
    #[serde(default)]
    pub gzip_vary: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gzip_disable: Option<String>,
    #[serde(default)]
    pub gzip_request: bool,
    #[serde(default)]
    pub brotli: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub brotli_types: Vec<String>,
    #[serde(default = "default_brotli_min_length")]
    pub brotli_min_length: u64,
    #[serde(default = "default_brotli_comp_level")]
    pub brotli_comp_level: u32,
    /// Bound on resolving the upstream host name. Accepts a millisecond
    /// integer or a duration string (`"5s"`); `0` disables the bound.
    #[serde(
        default = "default_dns_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub dns_timeout: Duration,
    /// Bound on one single TCP connect attempt to an upstream address.
    #[serde(
        default = "default_connect_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub connect_timeout: Duration,
    /// Bound on the TLS handshake with the upstream (`https` forward).
    #[serde(
        default = "default_tls_handshake_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub tls_handshake_timeout: Duration,
    /// Bound on the HTTP/1 client connection handshake that starts the
    /// upstream request over a direct, TLS or tunnel byte stream.
    #[serde(
        default = "default_http_handshake_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub http_handshake_timeout: Duration,
    /// Bound on opening the tunnel stream on the tunnel forwarding path.
    /// `0` (default) keeps `tunnel_mgr`'s own `connect_timeout` as the only
    /// bound for that stage.
    #[serde(
        default = "default_tunnel_open_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub tunnel_open_timeout: Duration,
    /// Bound on waiting for the upstream response head after the request
    /// head (and buffered body) was written.
    #[serde(
        default = "default_response_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub response_timeout: Duration,
    /// Idle bound between two successive inbound request body chunks. The
    /// body size and the time a legitimate upload needs are both unknown, so
    /// this is a progress bound rather than a total budget: it only fails a
    /// client that stops sending (`0` disables it).
    #[serde(
        default = "default_request_body_idle_timeout",
        deserialize_with = "timeout_duration::deserialize",
        serialize_with = "timeout_duration::serialize"
    )]
    pub request_body_idle_timeout: Duration,
}

impl ServerConfig for ProcessChainHttpServerConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn server_type(&self) -> String {
        "http".to_string()
    }

    fn get_config_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

#[derive(Clone)]
pub struct HttpServerContext {
    pub server_mgr: ServerManagerWeakRef,
    pub global_process_chains: GlobalProcessChainsRef,
    pub js_externals: JsExternalsManagerRef,
    pub tunnel_manager: TunnelManager,
    pub global_collection_manager: GlobalCollectionManagerRef,
}

impl HttpServerContext {
    pub fn new(
        server_mgr: ServerManagerWeakRef,
        global_process_chains: GlobalProcessChainsRef,
        js_externals: JsExternalsManagerRef,
        tunnel_manager: TunnelManager,
        global_collection_manager: GlobalCollectionManagerRef,
    ) -> Self {
        Self {
            server_mgr,
            global_process_chains,
            js_externals,
            tunnel_manager,
            global_collection_manager,
        }
    }
}

impl ServerContext for HttpServerContext {
    fn get_server_type(&self) -> String {
        "http".to_string()
    }
}

pub struct ProcessChainHttpServerFactory;

impl ProcessChainHttpServerFactory {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl ServerFactory for ProcessChainHttpServerFactory {
    async fn create(
        &self,
        config: Arc<dyn ServerConfig>,
        context: Option<ServerContextRef>,
    ) -> ServerResult<Vec<Server>> {
        let config = config
            .as_any()
            .downcast_ref::<ProcessChainHttpServerConfig>()
            .ok_or(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid process chain http server config"
            ))?;

        let context = context.ok_or(server_err!(
            ServerErrorCode::InvalidConfig,
            "http server context is required"
        ))?;
        let context = context
            .as_ref()
            .as_any()
            .downcast_ref::<HttpServerContext>()
            .ok_or(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid http server context"
            ))?;
        let mut builder = ProcessChainHttpServer::builder()
            .hook_point(config.hook_point.clone())
            .id(config.id.clone())
            .server_mgr(context.server_mgr.clone())
            .tunnel_manager(context.tunnel_manager.clone())
            .global_process_chains(context.global_process_chains.clone())
            .js_externals(context.js_externals.clone())
            .global_collection_manager(context.global_collection_manager.clone())
            .trusted_upstreams(config.trusted_upstreams.clone())
            .timeouts(HttpServerTimeouts::from_config(config));
        let compression = ProcessChainHttpServerBuilder::build_compression_settings(config)?;
        builder = builder.compression(compression);
        if config.h3_port.is_some() {
            builder = builder.h3_port(config.h3_port.clone().unwrap());
        }
        if config.version.is_some() {
            builder = builder.version(config.version.clone().unwrap());
        }
        if let Some(post_hook_point) = config.post_hook_point.as_ref() {
            builder = builder.post_hook_point(post_hook_point.clone());
        }
        let server = builder.build().await?;
        Ok(vec![Server::Http(Arc::new(server))])
    }
}

/// What the access log shows of a URL. A query can carry a capability (`bkt_` tokens,
/// `/ndn/` hints, session tokens), so only its presence is kept.
fn loggable_url(url: &str) -> String {
    match url.split_once('?') {
        Some((path, _)) => format!("{path}?<redacted>"),
        None => url.to_string(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_access_log_never_shows_a_query() {
        use super::loggable_url;
        assert_eq!(loggable_url("/ndn/cyfile:ab?hint=%7B%22token%22%3A%22bkt_secret%22%7D"), "/ndn/cyfile:ab?<redacted>");
        assert_eq!(loggable_url("https://z.example/bucket/v1/a/b?token=bkt_secret&version=1"), "https://z.example/bucket/v1/a/b?<redacted>");
        assert_eq!(loggable_url("/plain/path"), "/plain/path");
        assert_eq!(loggable_url("-"), "-");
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
            .serve_request(simple_get_request("/slow"), StreamInfo::default())
            .await
            .expect_err("a silent upstream must not produce a response");
        let elapsed = started.elapsed();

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
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = hyper::service::service_fn(
                |req: http::Request<hyper::body::Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Ok::<_, ServerError>(http::Response::new(
                        Full::new(Bytes::from_static(b"late"))
                            .map_err(|e| match e {})
                            .boxed(),
                    ))
                },
            );
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let server = build_forward_server(
            "test_upload_head_deadline",
            addr,
            HttpServerTimeouts {
                response: Duration::from_millis(50),
                request_body_idle: Duration::from_secs(2),
                ..HttpServerTimeouts::default()
            },
        )
        .await;
        let body = TimedBody::new(
            vec![Bytes::from_static(b"payload")],
            Duration::from_millis(10),
            false,
        )
        .boxed();
        let request = http::Request::builder()
            .method("POST")
            .uri("/upload")
            .body(body)
            .unwrap();
        let started = Instant::now();
        let error = server
            .serve_request(request, StreamInfo::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ServerErrorCode::ResponseHeadTimeout, "{error}");
        assert!(started.elapsed() < Duration::from_millis(250));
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
}
