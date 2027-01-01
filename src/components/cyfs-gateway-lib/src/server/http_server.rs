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
use crate::global_process_chains::{GlobalProcessChainsRef, create_service_chain_executor};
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
use std::fmt::{self, Write as _};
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
    // The server owns the linked templates. Each request forks its own
    // execution state, including a separate environment for the post hook.
    executor: ProcessChainLibExecutor,
    post_executor: Option<ProcessChainLibExecutor>,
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
                    LoggableUrl(request_url.as_str())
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
                Ok(Ok(stream)) => {
                    crate::enable_tcp_nodelay(&stream);
                    return Ok((stream, addr));
                }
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
        upstream: &LoggableUrl<&str>,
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
        let (executor, _) = create_service_chain_executor(
            builder.hook_point.as_ref().unwrap(),
            global_process_chains.clone(),
            global_collection_manager.clone(),
            external_commands.clone(),
            builder.js_externals.clone(),
        )
        .await
        .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;
        let post_executor = if let Some(post_hook_point) = builder.post_hook_point.as_ref() {
            let (post_executor, _) = create_service_chain_executor(
                post_hook_point,
                global_process_chains,
                global_collection_manager,
                external_commands,
                builder.js_externals,
            )
            .await
            .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;
            Some(post_executor)
        } else {
            None
        };
        let trusted_upstreams = parse_trusted_upstreams(&builder.trusted_upstreams)?;
        Ok(ProcessChainHttpServer {
            id: builder.id.unwrap(),
            version,
            h3_port: builder.h3_port,
            server_mgr,
            executor,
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
                LoggableUrl(&raw_url),
                e
            )
        })?;
        let upstream_origin_uri = Self::origin_form_uri(request_url.as_str());
        let request_label = LoggableUrl(request_url.as_str());
        debug!("handle_upstream url: {}", request_label);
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
                        request_label
                    )
                })?;
                let connect_port = request_url.port_or_known_default().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream port in url: {}",
                        request_label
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
                    &request_label,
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
                        request_label
                    )
                })?;
                let connect_port = request_url.port_or_known_default().ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "Missing upstream port in url: {}",
                        request_label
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
                    &LoggableUrl(upstream_label.as_str()),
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
                let target_label = LoggableUrl(target_url);
                let tunnel_url = Url::parse(target_url).map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "invalid forward url {}: {}",
                        target_label,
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
                                target_label,
                                tunnel_open_timeout.as_millis(),
                                self.id,
                                e
                            );
                        }
                        return Err(server_err!(
                            ServerErrorCode::TunnelError,
                            "Failed to open tunnel to {}: {}",
                            target_label,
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
                            target_label,
                            e
                        ));
                    }
                    Err(()) => {
                        *timed_out = true;
                        return Err(server_err!(
                            ServerErrorCode::StreamError,
                            "Failed to build tunnel client connection to {}: http handshake timeout after {}ms",
                            target_label,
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
                    &target_label,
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

    fn source_env_vars(sources: &RequestSourceInfo) -> [(&'static str, Option<&String>); 6] {
        [
            ("REQ_remote_ip", sources.source_ip.as_ref()),
            ("REQ_remote_port", sources.source_port.as_ref()),
            ("REQ_conn_remote_ip", sources.conn_source_ip.as_ref()),
            ("REQ_conn_remote_port", sources.conn_source_port.as_ref()),
            ("REQ_real_remote_ip", sources.real_source_ip.as_ref()),
            ("REQ_real_remote_port", sources.real_source_port.as_ref()),
        ]
    }

    // Capacity only. Count individual IP and port fields since a restored
    // source may have no port. An invalid destination can overestimate by
    // two entries. Parsing and registration still happen exactly once.
    fn stream_var_count(info: Option<&StreamInfo>, sources: Option<&RequestSourceInfo>) -> usize {
        let source_count = sources.map_or(0, |s| {
            Self::source_env_vars(s)
                .iter()
                .filter(|(_, v)| v.is_some())
                .count()
        });
        source_count
            + info.map_or(0, |i| {
                2 * usize::from(i.dst_addr.is_some())
                    + usize::from(i.source_mac.is_some())
                    + usize::from(i.source_hostname.is_some())
                    + usize::from(i.source_online_secs.is_some())
            })
    }

    async fn create_source_env_vars(
        global_env: &EnvRef,
        sources: &RequestSourceInfo,
    ) -> ServerResult<()> {
        for (name, value) in Self::source_env_vars(sources) {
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
            Some(executor) => executor.fork(),
            None => return Ok(resp),
        };

        let resp_map = HttpResponseHeaderMap::new(resp);
        let global_env = post_executor.global_env();
        // The post hook also binds RESP.
        global_env.init_local_with_capacity(1 + Self::stream_var_count(info, sources));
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
    target: &LoggableUrl<&str>,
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
    // Only a downstream service or forwarder can observe this extension.
    // Always replace a previous hop's values, even when all fields are absent.
    fn attach_request_sources(
        req: &mut http::Request<BoxBody<Bytes, ServerError>>,
        sources: &RequestSourceInfo,
    ) {
        req.extensions_mut().insert(HttpRequestProcessChainVars {
            req_remote_ip: sources.source_ip.clone(),
            req_remote_port: sources.source_port.clone(),
            req_conn_remote_ip: sources.conn_source_ip.clone(),
            req_conn_remote_port: sources.conn_source_port.clone(),
            req_real_remote_ip: sources.real_source_ip.clone(),
            req_real_remote_port: sources.real_source_port.clone(),
        });
    }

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
        // Use the normalized ingress target for logs, dispatch rejections and
        // authenticated service handoffs, even if the chain rewrites the request.
        let original_host = req.headers().get(http::header::HOST).cloned();
        let original_uri = req.uri().clone();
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
        let req = match apply_request_decompression(req, &self.compression) {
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

        let req_host = original_host
            .as_ref()
            .and_then(|host| host.to_str().ok())
            .unwrap_or("none");
        let req_remote = info.src_addr.as_deref().unwrap_or("unknown");

        info!(
            "{} - - \"{} {} {}\" host=\"{}\" ua=\"{}\" referer=\"{}\" xff=\"{}\" server=\"{}\"",
            req_remote,
            req_info.method,
            LoggableUrl(&original_uri),
            Self::request_version(req.version()),
            req_host,
            Self::request_header_value(&req, "user-agent"),
            LoggableUrl(Self::request_header_value(&req, "referer")),
            Self::request_header_value(&req, "x-forwarded-for"),
            self.id,
        );

        // Keep the ingress snapshot for post hooks and handoff. The script
        // can rewrite forwarded headers, so never resolve these fields again.
        let sources = Arc::new(sources);
        let executor = self.executor.fork();

        let global_env = executor.global_env();
        // Header aliases, REQ, REQ_url and the available stream fields.
        global_env.init_local_with_capacity(
            cyfs_process_chain::HTTP_REQUEST_HEADER_VARS.len()
                + 2
                + Self::stream_var_count(Some(&info), Some(&sources)),
        );
        Self::create_source_env_vars(global_env, &sources).await?;
        let req_map = HttpRequestHeaderMap::new_with_shared_sources(req, Arc::clone(&sources));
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

        // Most requests never need a delivery identity. Defer URL parsing and
        // canonicalization to the one branch that consumes it. A verified
        // service handoff needs it even when is_dispatch returned false.
        let original_target = || {
            dispatch_target_from_parts(original_host.as_ref(), &original_uri).unwrap_or_default()
        };
        let ret = match ret {
            Ok(ret) => ret,
            Err(_) if dispatch => {
                return Ok(dispatch_rejected(
                    StatusCode::BAD_GATEWAY,
                    &original_target(),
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
                                &original_target(),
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
                                &original_target(),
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
                    self.id,
                    req_remote,
                    req_info.method,
                    req_host,
                    LoggableUrl(&original_uri),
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
                                &original_target(),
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
                    self.id,
                    req_remote,
                    req_info.method,
                    req_host,
                    LoggableUrl(&original_uri),
                    ret.value,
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
                            if let Some(server_mgr) = self.server_mgr.upgrade() {
                                if let Some(service) = server_mgr.get_http_server(server_id) {
                                    Self::attach_request_sources(&mut post_req, &sources);
                                    if let Some(principal) = verified_principal {
                                        post_req.extensions_mut().insert(VerifiedDispatchContext {
                                            principal,
                                            target: original_target(),
                                            credentials: dispatch_credentials,
                                            received_at_ms,
                                            ingress: self.id.clone(),
                                        });
                                    }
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
                                    LoggableUrl(&original_uri),
                                    server_id
                                );
                            } else {
                                log::error!("server manager is unavailable");
                            }
                            let response = if dispatch {
                                dispatch_rejected(
                                    StatusCode::BAD_GATEWAY,
                                    &original_target(),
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
                            let mut post_req = req_map.into_request().map_err(|e| {
                                server_err!(ServerErrorCode::ProcessChainError, "{}", e)
                            })?;
                            Self::attach_request_sources(&mut post_req, &sources);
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
                            let mut post_req = req_map.into_request().map_err(|e| {
                                server_err!(ServerErrorCode::ProcessChainError, "{}", e)
                            })?;
                            Self::attach_request_sources(&mut post_req, &sources);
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
                                    &original_target(),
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
            response = dispatch_rejected(StatusCode::NOT_FOUND, &original_target(), "no-handler");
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
struct LoggableUrl<T>(T);

impl<T: fmt::Display> fmt::Display for LoggableUrl<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Uri formats in pieces. Once we see '?', suppress every subsequent
        // write, including a query delivered separately from the delimiter.
        struct RedactQuery<'a> {
            out: &'a mut dyn fmt::Write,
            redacted: bool,
        }

        impl fmt::Write for RedactQuery<'_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                if self.redacted {
                    return Ok(());
                }
                if let Some((path, _)) = text.split_once('?') {
                    self.redacted = true;
                    self.out.write_str(path)?;
                    self.out.write_str("?<redacted>")
                } else {
                    self.out.write_str(text)
                }
            }
        }

        let mut writer = RedactQuery {
            out: f,
            redacted: false,
        };
        write!(writer, "{}", self.0)
    }
}

#[cfg(test)]
#[path = "http_server_tests.rs"]
mod tests;
