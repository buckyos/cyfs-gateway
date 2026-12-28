use super::package::*;
use super::protocol::*;
use super::stream_helper::RTcpStreamBuildHelper;
use std::collections::{HashMap, HashSet};

use crate::rtcp::datagram::RTcpTunnelDatagramClient;
use crate::tunnel::TunnelBox;
use crate::tunnel_url_status::{
    TunnelProbeOptions, TunnelUrlStatus, TunnelUrlStatusSource, normalize_tunnel_url,
    reachable_status, unreachable_status,
};
use crate::{
    DatagramClientBox, EncryptedStream, EncryptionRole, Tunnel, TunnelEndpoint, TunnelError,
    TunnelManager, TunnelResult, get_dest_info_from_url_path, has_scheme,
};
use anyhow::Result;
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use buckyos_kit::{AsyncStream, buckyos_get_unix_timestamp};
use futures_util::stream::{FuturesUnordered, StreamExt};
use hex::ToHex;
use hkdf::Hkdf;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use log::*;
use name_client::*;
use name_lib::*;
use percent_encoding::percent_decode_str;
use rand::Rng;
use sha2::Sha256;
use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, IntoRawSocket};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError, oneshot};
use tokio::task;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use url::Url;
use x25519_dalek::{EphemeralSecret, PublicKey};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcpPeerIdentityRequirement {
    #[default]
    AuthorityCurrent,
    TrustedSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RtcpPeerIdentityConfig {
    pub requirement: RtcpPeerIdentityRequirement,
    pub dns_txt_bootstrap: bool,
}

impl Default for RtcpPeerIdentityConfig {
    fn default() -> Self {
        Self {
            requirement: RtcpPeerIdentityRequirement::AuthorityCurrent,
            dns_txt_bootstrap: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcpAnonymousAdmission {
    Allow,
    #[default]
    Reject,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcpNamedMinRelation {
    #[default]
    SameZone,
    KnownOwner,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum RtcpAuthorityReconfirmMaxAge {
    Seconds(u64),
    Text(String),
}

impl Default for RtcpAuthorityReconfirmMaxAge {
    fn default() -> Self {
        Self::Text("unlimited".to_string())
    }
}

impl RtcpAuthorityReconfirmMaxAge {
    fn as_secs(&self) -> Result<Option<u64>, String> {
        match self {
            Self::Seconds(value) => Ok(Some(*value)),
            Self::Text(value) if value.eq_ignore_ascii_case("unlimited") => Ok(None),
            Self::Text(value) => value
                .parse::<u64>()
                .map(Some)
                .map_err(|_| format!("invalid authority_reconfirm_max_age '{}'", value)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RtcpInboundAdmissionConfig {
    pub anonymous: RtcpAnonymousAdmission,
    pub named_min_relation: RtcpNamedMinRelation,
    pub authority_reconfirm_max_age: RtcpAuthorityReconfirmMaxAge,
}

impl Default for RtcpInboundAdmissionConfig {
    fn default() -> Self {
        Self {
            anonymous: RtcpAnonymousAdmission::Reject,
            named_min_relation: RtcpNamedMinRelation::SameZone,
            authority_reconfirm_max_age: RtcpAuthorityReconfirmMaxAge::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RtcpLivenessConfig {
    pub ping_interval_secs: u64,
    pub pong_timeout_secs: u64,
    pub max_missed_pongs: u32,
    // Any tunnel whose control channel has been silent this long is probed
    // with a Ping and closed if no Pong arrives within pong_timeout_secs.
    pub idle_probe_secs: u64,
    // A tunnel this side initiated is closed after this long without opening
    // or accepting a stream; keep-tunnel and URL probes count as use.
    pub idle_timeout_secs: u64,
}

impl Default for RtcpLivenessConfig {
    fn default() -> Self {
        Self {
            ping_interval_secs: 30,
            pong_timeout_secs: 10,
            max_missed_pongs: 3,
            idle_probe_secs: 60,
            idle_timeout_secs: 600,
        }
    }
}

// A configurable operational limit keeps ordinary tunnels small, while the
// hard ceiling prevents a configuration mistake from restoring unbounded
// per-tunnel replay state. Stream IDs remain remembered for the whole key
// epoch; reaching the limit retires the tunnel instead of evicting history.
const DEFAULT_MAX_STREAM_IDS_PER_TUNNEL: usize = 1 << 16;
const MAX_STREAM_IDS_PER_TUNNEL_HARD_LIMIT: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RtcpLimitsConfig {
    pub max_pending_handshakes: usize,
    pub handshake_requests_per_second: u32,
    pub handshake_request_burst: u32,
    pub max_pending_stream_builds_per_tunnel: usize,
    pub max_stream_ids_per_tunnel: usize,
    pub max_datagram_bytes: usize,
    pub handshake_timeout_secs: u64,
    pub stream_requests_per_second: u32,
    pub stream_request_burst: u32,
}

impl Default for RtcpLimitsConfig {
    fn default() -> Self {
        Self {
            max_pending_handshakes: 256,
            handshake_requests_per_second: 16,
            handshake_request_burst: 32,
            max_pending_stream_builds_per_tunnel: 64,
            max_stream_ids_per_tunnel: DEFAULT_MAX_STREAM_IDS_PER_TUNNEL,
            max_datagram_bytes: super::datagram::MAX_RTCP_DATAGRAM_BYTES,
            handshake_timeout_secs: 15,
            stream_requests_per_second: 32,
            stream_request_burst: 64,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RtcpSecurityConfig {
    pub peer_identity: RtcpPeerIdentityConfig,
    pub inbound_admission: RtcpInboundAdmissionConfig,
    pub liveness: RtcpLivenessConfig,
    pub limits: RtcpLimitsConfig,
}

impl RtcpSecurityConfig {
    pub fn validate(&self) -> Result<(), String> {
        let _ = self
            .inbound_admission
            .authority_reconfirm_max_age
            .as_secs()?;
        if self.liveness.ping_interval_secs == 0
            || self.liveness.pong_timeout_secs == 0
            || self.liveness.max_missed_pongs == 0
            || self.liveness.idle_probe_secs == 0
            || self.liveness.idle_timeout_secs == 0
        {
            return Err("rtcp liveness values must be greater than zero".to_string());
        }
        if self.limits.max_pending_handshakes == 0
            || self.limits.handshake_requests_per_second == 0
            || self.limits.handshake_request_burst == 0
            || self.limits.max_pending_stream_builds_per_tunnel == 0
            || self.limits.max_stream_ids_per_tunnel == 0
            || self.limits.handshake_timeout_secs == 0
            || self.limits.stream_requests_per_second == 0
            || self.limits.stream_request_burst == 0
        {
            return Err("rtcp limits must be greater than zero".to_string());
        }
        if self.limits.max_stream_ids_per_tunnel > MAX_STREAM_IDS_PER_TUNNEL_HARD_LIMIT {
            return Err(format!(
                "rtcp max_stream_ids_per_tunnel must be in 1..={}",
                MAX_STREAM_IDS_PER_TUNNEL_HARD_LIMIT
            ));
        }
        if self.limits.max_datagram_bytes == 0
            || self.limits.max_datagram_bytes > super::datagram::MAX_RTCP_DATAGRAM_BYTES
        {
            return Err(format!(
                "rtcp max_datagram_bytes must be in 1..={}",
                super::datagram::MAX_RTCP_DATAGRAM_BYTES
            ));
        }
        Ok(())
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum RtcpIdentityTrust {
    DnsTxtBootstrap,
    KeyDid,
    TrustedHostSnapshot,
    TrustedZoneSnapshot,
    MethodAuthorityCurrent,
}

impl fmt::Display for RtcpIdentityTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::DnsTxtBootstrap => "dns_txt_bootstrap",
            Self::KeyDid => "key_did",
            Self::TrustedHostSnapshot => "trusted_host_snapshot",
            Self::TrustedZoneSnapshot => "trusted_zone_snapshot",
            Self::MethodAuthorityCurrent => "method_authority_current",
        };
        f.write_str(value)
    }
}

pub struct RTcp {
    inner: Arc<RTcpInner>,
    handle: Mutex<Option<JoinHandle<()>>>,
    runtime_tasks: Arc<RTcpRuntimeTasks>,
    cleanup_tasks: Arc<RTcpCleanupTasks>,
    shutdown_lock: Mutex<()>,
}

struct RTcpRuntimeTasks {
    tasks: std::sync::Mutex<Option<JoinSet<()>>>,
}

impl RTcpRuntimeTasks {
    fn new() -> Self {
        Self {
            tasks: std::sync::Mutex::new(Some(JoinSet::new())),
        }
    }

    fn try_spawn<F>(&self, future: F) -> Result<(), F>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.tasks.lock().unwrap();
        let Some(tasks) = tasks.as_mut() else {
            return Err(future);
        };
        while tasks.try_join_next().is_some() {}
        tasks.spawn(future);
        Ok(())
    }

    fn spawn<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.try_spawn(future).is_ok()
    }

    async fn shutdown(&self) {
        let tasks = self.tasks.lock().unwrap().take();
        let Some(mut tasks) = tasks else {
            return;
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

// Cleanup is deliberately owned separately from cancellable runtime work.
// RTcp::shutdown first aborts and joins every runtime task, allowing their
// destructors to register cleanup here, and only then closes and drains this
// set. Every cleanup has its own deadline, so shutdown neither cancels it nor
// waits forever for a contended lock or transport I/O.
struct RTcpCleanupTasks {
    tasks: std::sync::Mutex<Option<JoinSet<()>>>,
}

impl RTcpCleanupTasks {
    fn new() -> Self {
        Self {
            tasks: std::sync::Mutex::new(Some(JoinSet::new())),
        }
    }

    fn spawn<F>(&self, description: &'static str, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.tasks.lock().unwrap();
        let Some(tasks) = tasks.as_mut() else {
            // This can only happen after all RTCP-owned runtime tasks have
            // already been joined. A production cleanup producer reaching
            // this branch would violate shutdown's ownership ordering.
            error!(
                "reject RTCP cleanup task after cleanup drain started: {}",
                description
            );
            return false;
        };
        while tasks.try_join_next().is_some() {}
        tasks.spawn(async move {
            if timeout(RTCP_TUNNEL_CLOSE_TIMEOUT, future).await.is_err() {
                warn!(
                    "timed out after {:?} while {}",
                    RTCP_TUNNEL_CLOSE_TIMEOUT, description
                );
            }
        });
        true
    }

    async fn shutdown(&self) {
        let tasks = self.tasks.lock().unwrap().take();
        let Some(mut tasks) = tasks else {
            return;
        };
        while let Some(result) = tasks.join_next().await {
            if let Err(err) = result {
                warn!("RTCP cleanup task failed while draining: {}", err);
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RTcpSourceDeviceInfo {
    pub device_doc_jwt: Option<String>,
    pub name: Option<String>,
    pub owner: Option<String>,
    pub zone_did: Option<String>,
    pub identity_trust: Option<RtcpIdentityTrust>,
    pub canonical_device_id: Option<String>,
}

impl Drop for RTcp {
    fn drop(&mut self) {
        log::debug!("RTcp {} drop", self.inner.this_device_did.to_string());
        if let Some(handle) = self.handle.get_mut().take() {
            handle.abort();
        }
        if let Ok(mut tasks) = self.runtime_tasks.tasks.lock() {
            if let Some(tasks) = tasks.as_mut() {
                tasks.abort_all();
            }
        }
    }
}

impl RTcp {
    pub async fn shutdown(&self) {
        let _shutdown_guard = self.shutdown_lock.lock().await;
        let tunnels = self.inner.tunnel_map.begin_shutdown().await;
        let handle = self.handle.lock().await.take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
        self.runtime_tasks.shutdown().await;
        self.cleanup_tasks.shutdown().await;
        RTcpTunnelMap::close_detached(tunnels, "RTCP stack shutdown").await;
        self.inner.tunnel_map.finish_shutdown().await;
    }
}

impl RTcp {
    pub fn new(
        this_device_did: DID,
        bind_addr: String,
        private_key_pkcs8_bytes: Option<[u8; 48]>,
        this_device_doc_jwt: Option<String>,
        listener: RTcpListenerRef,
    ) -> RTcp {
        let runtime_tasks = Arc::new(RTcpRuntimeTasks::new());
        let inner = Arc::new(RTcpInner::new(
            this_device_did,
            bind_addr,
            private_key_pkcs8_bytes,
            this_device_doc_jwt,
            listener,
        ));
        *inner.runtime_tasks.write().unwrap() = Arc::downgrade(&runtime_tasks);
        let cleanup_tasks = inner.cleanup_tasks.clone();
        RTcp {
            inner,
            handle: Mutex::new(None),
            runtime_tasks,
            cleanup_tasks,
            shutdown_lock: Mutex::new(()),
        }
    }

    pub fn set_reuse_address(&mut self, reuse_address: bool) {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.reuse_address = reuse_address;
        } else {
            warn!("set_reuse_address ignored: rtcp already shared");
        }
    }

    // Provides the tunnel framework entry point that create_tunnel uses when the
    // RTCP stack id carries a `params@remote` bootstrap URL. Must be called
    // before the stack is cloned into an Arc, otherwise the setter is a no-op.
    pub fn set_tunnel_manager(&mut self, tunnel_manager: TunnelManager) {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.tunnel_manager = Some(tunnel_manager);
        } else {
            warn!("set_tunnel_manager ignored: rtcp already shared");
        }
    }

    pub fn set_security_config(&mut self, security: RtcpSecurityConfig) -> Result<(), String> {
        security.validate()?;
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.pending_handshakes =
                Arc::new(Semaphore::new(security.limits.max_pending_handshakes));
            inner.security = security;
            Ok(())
        } else {
            Err("set_security_config must be called before RTcp is shared".to_string())
        }
    }

    pub async fn start(&mut self) -> TunnelResult<()> {
        self.inner.tunnel_map.ensure_running().await?;
        let inner = self.inner.clone();
        let handle = inner.start().await?;
        *self.handle.lock().await = Some(handle);
        Ok(())
    }

    pub async fn create_tunnel(
        &self,
        tunnel_stack_id: Option<&str>,
    ) -> TunnelResult<Box<dyn TunnelBox>> {
        self.inner.create_tunnel(tunnel_stack_id).await
    }

    pub async fn probe_url(
        &self,
        url: &Url,
        options: &TunnelProbeOptions,
    ) -> TunnelResult<TunnelUrlStatus> {
        self.inner.probe_url(url, options).await
    }

    pub async fn close_tunnel_for_url(&self, url: &Url, reason: &str) {
        self.inner.close_tunnel_for_url(url, reason).await;
    }
}

// v4 anti-replay: tunnel_token lifetime. The signed token carries iat/exp;
// the responder applies JWT expiry leeway plus an explicit future-iat bound.
// A legitimate Hello thus tolerates bounded clock skew while keeping the
// replay window short.
const TUNNEL_TOKEN_EXP_SECS: u64 = 60;

// JWT validation leeway used when decoding `tunnel_token`. The nonce cache
// must outlive the full acceptance window (`exp + JWT_LEEWAY_SECS`), or a
// replay between `exp` and `exp + leeway` would still pass signature
// validation while finding a freshly-evicted nonce slot. The constant is
// referenced both when constructing `Validation` and when computing the
// nonce-cache retain deadline, so the two windows stay in lock-step.
const JWT_LEEWAY_SECS: u64 = 60;

// Max time the responder will wait for the initiator's HelloAckConfirm, and
// the initiator will wait for the responder's HelloAck. Keeps stuck
// handshakes from pinning an (aes_key, nonce_base) slot.
const HELLO_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

// Tunnels are already marked closed and detached before transport cleanup, so
// shutdown may continue after this whole-batch deadline without reopening work.
const RTCP_TUNNEL_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

// Happy Eyeballs style stagger between direct RTCP connection attempts. The
// address order still matters, but a slow first candidate no longer blocks the
// next one until it fully fails.
const DIRECT_CONNECT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
const DIRECT_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

// How long create_tunnel keeps handing out a live tunnel from the last
// resolution of a named target (see `reuse_tunnel_by_recent_identity`).
// Within FRESH_FOR nothing is queried. After that the next call still gets the
// tunnel at once and revalidates the name off the stream path. A resolution
// older than USABLE_FOR is not used at all: that call waits for the authority,
// as every call did before.
const PEER_IDENTITY_FRESH_FOR: Duration = Duration::from_secs(5);
const PEER_IDENTITY_USABLE_FOR: Duration = Duration::from_secs(10 * 60);
const PEER_IDENTITY_CACHE_CAPACITY: usize = 4096;

// Stable process-local identity for compare-and-remove in RTcpTunnelMap.
// Tunnel keys identify a peer/path and are intentionally reused across
// reconnects; they cannot distinguish a superseded instance from its
// replacement.
static NEXT_RTCP_TUNNEL_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

// Upper bound on NonceCache size. Each entry is ~100 bytes, so 16k entries
// caps memory at roughly 1.6 MiB. A healthy peer hits nowhere near this;
// hitting the cap implies sustained abuse, at which point we evict the
// oldest pending entries to avoid unbounded growth. Eviction under abuse
// is acceptable: eviction only re-opens replay for tokens that would
// otherwise also be expiring shortly, and the attacker still needs a valid
// signed token to get past signature verification.
const NONCE_CACHE_CAP: usize = 16 * 1024;

// Tracks (from_id, nonce) pairs from successfully-verified Hello tokens
// so a replayed token -- identical bytes, same signature -- is rejected
// before we do any expensive crypto beyond the signature check. Entries
// are evicted once the associated token's `exp` has passed (plus a small
// grace), since a token that can no longer be validated is no longer a
// replay vector.
struct NonceCache {
    seen: Mutex<HashMap<(String, String), u64>>,
}

impl NonceCache {
    fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    // Returns true if this (from_id, nonce) had not been seen while still
    // within its retention window. `retain_until_ts` must be the last
    // timestamp at which the corresponding JWT is still signature-valid
    // (i.e. `exp + leeway`); keeping the cache aligned with the signature
    // acceptance window is what makes replay-rejection airtight.
    async fn insert_if_fresh(
        &self,
        from_id: &str,
        nonce: &str,
        retain_until_ts: u64,
        now_ts: u64,
    ) -> bool {
        let mut seen = self.seen.lock().await;
        // Opportunistic cleanup: drop entries whose retention has passed.
        // This is O(n) but only runs when we're already taking the lock
        // to insert, and n is capped below.
        seen.retain(|_, retain_until| *retain_until > now_ts);

        let key = (from_id.to_owned(), nonce.to_owned());
        if seen.contains_key(&key) {
            return false;
        }

        if seen.len() >= NONCE_CACHE_CAP {
            // Evict whatever entry will expire soonest. Under sustained
            // abuse this gives up the strongest anti-replay guarantee on
            // the oldest entries, but prevents unbounded memory growth.
            if let Some(soonest) = seen
                .iter()
                .min_by_key(|(_, retain_until)| *retain_until)
                .map(|(k, _)| k.clone())
            {
                seen.remove(&soonest);
            }
        }

        seen.insert(key, retain_until_ts);
        true
    }
}

// Captures the initiator's per-handshake state from the moment the Hello
// is signed until HelloAck is verified and the session keys are derived.
//
// Held by-value across the network round-trip rather than by reference so
// `EphemeralSecret` (move-only, single-use) can be consumed exactly once
// when ECDH runs against the responder's ephemeral public key.
struct InitiatorHandshakeState {
    token: String,
    my_secret: EphemeralSecret,
    my_xpub_bytes: [u8; 32],
    my_xpub_hex: String,
    my_nonce_hex: String,
    responder_ed25519_pk_der: Vec<u8>,
    initiator_canonical_did: String,
    responder_did: String,
    responder_canonical_did: String,
    responder_trust: RtcpIdentityTrust,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RtcpAddressResolutionContext {
    target_did: DID,
    options: ResolveIpOptions,
    sn_nat_direct_ipv4: Option<HashSet<IpAddr>>,
}

impl RtcpAddressResolutionContext {
    fn without_device_info(
        target_did: DID,
        target_kind: ResolveIpTargetKind,
        zone_relation: ResolveIpZoneRelation,
    ) -> Self {
        Self {
            target_did,
            options: ResolveIpOptions::without_device_info(target_kind, zone_relation),
            sn_nat_direct_ipv4: None,
        }
    }

    fn verified_same_zone_device(
        target_did: DID,
        zone_did: DID,
        source: SameZoneEvidenceSource,
    ) -> Self {
        let evidence =
            VerifiedSameZoneDevice::from_verified_relation(target_did.clone(), zone_did, source);
        Self {
            target_did,
            options: ResolveIpOptions::verified_same_zone_device(evidence),
            sn_nat_direct_ipv4: None,
        }
    }

    fn sn_nat_direct_ipv4(zone: &ZoneDocument) -> Option<HashSet<IpAddr>> {
        zone.sn.as_deref().filter(|sn| !sn.trim().is_empty())?;
        let gateway = zone.oods.iter().find(|ood| ood.node_type.is_gateway())?;
        let device = zone.get_device_document(&gateway.name)?;
        if device.net_id.as_deref() != Some("nat") {
            return None;
        }

        let mut ips = device.ips.iter().copied().collect::<HashSet<_>>();
        if matches!(gateway.net_id.as_deref(), None | Some("wan")) {
            ips.extend(gateway.ip);
        }
        if let Some(addresses) = zone
            .extra_info
            .get("gateway_ips")
            .and_then(|v| v.as_array())
        {
            ips.extend(
                addresses
                    .iter()
                    .filter_map(|v| v.as_str()?.parse::<IpAddr>().ok()),
            );
        }
        ips.retain(IpAddr::is_ipv4);
        Some(ips)
    }

    async fn resolve_ips(&self) -> NSResult<Vec<IpAddr>> {
        let name = self.target_did.to_string();
        let Some(direct_ipv4) = &self.sn_nat_direct_ipv4 else {
            return resolve_ips_with_options(&name, self.options.clone()).await;
        };

        // The signed gateway addresses can exempt an A record from filtering,
        // but cannot introduce new destinations outside normal name resolution.
        let is_direct = |ip: &IpAddr| match ip {
            IpAddr::V4(_) => direct_ipv4.contains(ip),
            // Global unicast (2000::/3) excludes mapped IPv4 and the DNS64 well-known prefix.
            IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
        };
        if !direct_ipv4.is_empty() {
            let mut ips = resolve_ips_with_options(&name, self.options.clone()).await?;
            ips.retain(is_direct);
            if !ips.is_empty() {
                return Ok(ips);
            }
        }

        // IPv4-first lookup would stop at the SN relay and hide a usable AAAA.
        match resolve(&name, Some(RecordType::AAAA)).await {
            Ok(info) => Ok(info.address.into_iter().filter(is_direct).collect()),
            Err(NSError::NotFound(_)) => Ok(Vec::new()),
            Err(err) => Err(err),
        }
    }
}

enum ResolvedHandshakeDocument {
    Device(DeviceDocument),
    Zone(ZoneDocument),
}

#[derive(Clone, Debug)]
struct ResolvedHandshakeIdentity {
    semantic_did: DID,
    canonical_dev_did: DID,
    ed25519_pk_der: [u8; 32],
    trust: RtcpIdentityTrust,
    resolver_id: Option<String>,
    address_resolution: RtcpAddressResolutionContext,
    rtcp_port: Option<u16>,
    // True when the semantic DID is a logical *device* name whose resolution
    // must obey the one-to-one binding to its canonical DEV DID: DeviceDocument
    // resolutions and DNS TXT bootstrap hints. False for direct did:dev
    // targets and for ZoneDocument targets -- a zone delegating to its default
    // gateway is zone addressing, not a second device name.
    binds_logical_name: bool,
}

impl ResolvedHandshakeIdentity {
    fn logical_name_binding(&self) -> Option<OutboundNameBinding> {
        if !self.binds_logical_name {
            return None;
        }
        Some(OutboundNameBinding {
            logical_did: self.semantic_did.to_string(),
            canonical_dev_did: self.canonical_dev_did.to_string(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct VerifiedTunnelIdentity {
    logical_did: String,
    // The canonical did:dev derived from the verified document's default key.
    // It is the subject of the one-to-one binding arbitration: at any moment
    // a canonical DEV DID may belong to at most one verified logical name.
    canonical_dev_did: String,
    document_revision: DocRevision,
}

/// Outcome of handing a verified identity to the tunnel index.  Document
/// arbitration (same-iat conflict, older-than-best) already happened inside
/// name-client's `verify_document`; the index only orders revisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifiedCommitOutcome {
    Accepted,
    /// name-client rejected the body (same-iat conflict); only produced by
    /// tests of the map arbitration.
    #[allow(dead_code)]
    Rejected,
}

impl VerifiedCommitOutcome {
    fn stored(&self) -> bool {
        matches!(self, VerifiedCommitOutcome::Accepted)
    }
}

#[derive(Clone)]
struct PendingVerifiedCacheEntry {
    did: DID,
    document: EncodedDocument,
    identity: VerifiedTunnelIdentity,
}

struct VerifiedSourceDevice {
    source_device_id: String,
    canonical_dev_did: DID,
    source_device_info: Option<RTcpSourceDeviceInfo>,
    public_key: DecodingKey,
    identity_trust: RtcpIdentityTrust,
    zone_relation: ResolveIpZoneRelation,
    // A document that passed name-client's expected-owner verification.  It is
    // deliberately not cached yet: the responder first requires the peer to
    // prove possession of the device key and pass application authorization.
    verified_cache_entry: Option<PendingVerifiedCacheEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthorityConfirmationTicket {
    generation: u64,
    document_revision: DocRevision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthorityNegativeState {
    completed_at: u64,
    generation: u64,
    reason: String,
    rejected_revision: Option<DocRevision>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AuthorityConfirmationState {
    InFlight(AuthorityConfirmationTicket),
    Confirmed {
        completed_at: u64,
        document_revision: DocRevision,
    },
    Negative(AuthorityNegativeState),
    Unavailable {
        completed_at: u64,
        document_revision: DocRevision,
    },
}

struct HandshakeRateState {
    tokens: f64,
    last_refill: Instant,
}

// Decode a hex-encoded 32-byte X25519 public key. Used by both Hello and
// HelloAck JWT verification paths.
fn decode_x25519_pub_hex(hex_str: &str) -> Result<[u8; 32], TunnelError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| TunnelError::ReasonError(format!("decode x25519 pub hex error:{}", e)))?;
    bytes.try_into().map_err(|_| {
        TunnelError::ReasonError("x25519 pub key must be exactly 32 bytes".to_string())
    })
}

fn zone_relation_label(relation: ResolveIpZoneRelation) -> &'static str {
    match relation {
        ResolveIpZoneRelation::SameZone => "same_zone",
        ResolveIpZoneRelation::CrossZone => "cross_zone",
        ResolveIpZoneRelation::Unknown => "unknown",
    }
}

fn canonical_dev_did_from_ed25519_pk(ed25519_pk_der: &[u8; 32]) -> DID {
    let pkx = URL_SAFE_NO_PAD.encode(ed25519_pk_der);
    DID::new("dev", &pkx)
}

struct RTcpInner {
    tunnel_map: RTcpTunnelMap,
    stream_helper: RTcpStreamBuildHelper,
    listener: RTcpListenerRef,

    bind_addr: String,
    reuse_address: bool,
    this_device_did: DID, //name or did
    this_device_dev_did: DID,
    this_device_ed25519_sk: Option<EncodingKey>,
    this_device_doc_jwt: Option<String>,
    this_owner_did: Option<DID>,
    this_zone_did: Option<DID>,
    security: RtcpSecurityConfig,
    pending_handshakes: Arc<Semaphore>,
    handshake_rates: Arc<Mutex<HashMap<std::net::IpAddr, HandshakeRateState>>>,
    authority_confirmation_slots: Arc<Semaphore>,
    // Used by create_tunnel to build a bootstrap stream through the tunnel
    // framework when the stack id carries a `params@remote` prefix. None means
    // only direct TCP bootstrap is available (backward compatible path).
    tunnel_manager: Option<TunnelManager>,
    // v4: reject replayed Hello tokens by their embedded nonce.
    nonce_cache: NonceCache,
    // Coalesces concurrent create_tunnel calls after canonical target
    // resolution. Waiters re-check tunnel_map after the active creator exits.
    create_flights: RTcpCreateFlights,
    // Last successful resolution of each named outbound target, keyed by the
    // target DID. It only ever selects a tunnel that is already established;
    // a new handshake always uses an identity resolved for that handshake.
    peer_identities: crate::RevalidatingCache<ResolvedHandshakeIdentity>,
    // RTcp owns the task set. Keeping only a weak reference here avoids a
    // task-set -> task -> RTcpInner ownership cycle for long-lived tunnels.
    runtime_tasks: std::sync::RwLock<std::sync::Weak<RTcpRuntimeTasks>>,
    // Cleanup has a distinct owner because runtime shutdown aborts business
    // work. RTcp keeps the same Arc alive until every aborted producer has
    // dropped and registered its pending cleanup.
    cleanup_tasks: Arc<RTcpCleanupTasks>,
}

struct DirectTunnelAttempt {
    remote_addr: SocketAddr,
    tunnel: RTcpTunnel,
}

#[derive(Clone, Default)]
struct RTcpCreateFlights {
    active: Arc<std::sync::Mutex<HashSet<String>>>,
    notify: Arc<Notify>,
}

struct RTcpCreateFlightPermit {
    key: String,
    flights: RTcpCreateFlights,
}

impl RTcpCreateFlights {
    async fn acquire(&self, key: String) -> RTcpCreateFlightPermit {
        loop {
            // Enable the waiter before checking the set so notify_waiters()
            // cannot be lost if the active creator exits between the check
            // and await.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let acquired = self
                .active
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(key.clone());
            if acquired {
                return RTcpCreateFlightPermit {
                    key,
                    flights: self.clone(),
                };
            }
            notified.await;
        }
    }
}

impl Drop for RTcpCreateFlightPermit {
    fn drop(&mut self) {
        self.flights
            .active
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key);
        self.flights.notify.notify_waiters();
    }
}

struct EstablishedInboundTunnel {
    tunnel: RTcpTunnel,
    tunnel_key: String,
    source_device_id: String,
    source_addr: SocketAddr,
    registration: InboundTunnelRegistration,
    authority_confirmation: Option<(DID, String, std::net::IpAddr, DocRevision)>,
}

impl Drop for RTcpInner {
    fn drop(&mut self) {
        log::debug!("RTcpInner {} drop", self.this_device_did.to_string());
    }
}

impl RTcpInner {
    fn try_spawn_runtime_task<F>(&self, future: F) -> Result<(), F>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let task_set = self.runtime_tasks.read().unwrap().upgrade();
        if let Some(task_set) = task_set {
            task_set.try_spawn(future)
        } else {
            // Standalone RTcpInner values are used by focused tests. Production
            // RTcp instances always install the owned task set in RTcp::new.
            task::spawn(future);
            Ok(())
        }
    }

    fn spawn_runtime_task<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if self.try_spawn_runtime_task(future).is_err() {
            debug!("reject RTCP runtime task after shutdown started");
            false
        } else {
            true
        }
    }

    fn spawn_cleanup_task<F>(&self, description: &'static str, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.cleanup_tasks.spawn(description, future)
    }
}

impl RTcpInner {
    fn configure_tcp_keepalive(stream: &TcpStream) -> std::io::Result<()> {
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(30))
            .with_interval(Duration::from_secs(10));
        socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
    }

    fn extract_missing_field_name(err: &str) -> Option<String> {
        for marker in ["missing field `", "missing field '"] {
            if let Some(start) = err.find(marker) {
                let value_start = start + marker.len();
                let tail = &err[value_start..];
                if let Some(end) = tail.find(['`', '\'']) {
                    let field = tail[..end].trim();
                    if !field.is_empty() {
                        return Some(field.to_string());
                    }
                }
            }
        }

        None
    }

    fn extract_txt_value(record: &str, key: &str) -> Option<String> {
        let prefix = format!("{}=", key);
        for segment in record.split(';') {
            let segment = segment.trim();
            if segment.is_empty() {
                continue;
            }
            if let Some(value) = segment.strip_prefix(prefix.as_str()) {
                let value = value.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
        None
    }

    async fn resolve_handshake_identity_by_web_name_info(
        remote_did: &DID,
    ) -> Result<Option<ResolvedHandshakeIdentity>, String> {
        if remote_did.method != "web" {
            return Ok(None);
        }

        let web_host = remote_did
            .id
            .split(':')
            .next()
            .unwrap_or(remote_did.id.as_str())
            .trim();
        if web_host.is_empty() {
            return Ok(None);
        }

        debug!(
            "try resolve remote device {} exchange key by TXT records of {}",
            remote_did.to_string(),
            web_host
        );

        let name_info = resolve(web_host, Some(RecordType::TXT))
            .await
            .map_err(|e| format!("resolve {} TXT failed: {}", web_host, e))?;

        if name_info.txt.is_empty() {
            return Ok(None);
        }

        debug!(
            "resolve {} TXT for {} got {} records",
            web_host,
            remote_did.to_string(),
            name_info.txt.len()
        );

        let mut parse_errors = Vec::new();

        for (idx, record) in name_info.txt.iter().enumerate() {
            if let Some(dev_jwt) = Self::extract_txt_value(record.as_str(), "DEV") {
                let claims = match decode_jwt_claim_without_verify(dev_jwt.as_str()) {
                    Ok(v) => v,
                    Err(e) => {
                        if parse_errors.len() < 6 {
                            parse_errors.push(format!("TXT[{}] DEV jwt decode failed: {}", idx, e));
                        }
                        continue;
                    }
                };

                let x = match claims.get("x").and_then(|v| v.as_str()) {
                    Some(v) if !v.is_empty() => v,
                    _ => {
                        if parse_errors.len() < 6 {
                            parse_errors.push(format!("TXT[{}] DEV jwt has no x", idx));
                        }
                        continue;
                    }
                };

                let dev_did = DID::new("dev", x);
                if let Some(exchange_key) = dev_did.get_ed25519_auth_key() {
                    debug!(
                        "parsed non-authoritative bootstrap hint for {} as {} from {} TXT DEV (JWT signature intentionally not trusted)",
                        remote_did.to_string(),
                        dev_did.to_string(),
                        web_host
                    );
                    return Ok(Some(ResolvedHandshakeIdentity {
                        semantic_did: remote_did.clone(),
                        canonical_dev_did: dev_did,
                        ed25519_pk_der: exchange_key,
                        trust: RtcpIdentityTrust::DnsTxtBootstrap,
                        resolver_id: Some(format!("dns-txt:{}", web_host)),
                        address_resolution: RtcpAddressResolutionContext::without_device_info(
                            remote_did.clone(),
                            ResolveIpTargetKind::Unknown,
                            ResolveIpZoneRelation::Unknown,
                        ),
                        rtcp_port: None,
                        binds_logical_name: true,
                    }));
                }
            }
        }

        for (idx, record) in name_info.txt.iter().enumerate() {
            if let Some(pkx) = Self::extract_txt_value(record.as_str(), "PKX") {
                let x = pkx.split(':').next().unwrap_or(pkx.as_str());
                if !x.is_empty() {
                    let dev_did = DID::new("dev", x);
                    if let Some(exchange_key) = dev_did.get_ed25519_auth_key() {
                        debug!(
                            "resolve remote device {} handshake identity as {} by {} TXT PKX",
                            remote_did.to_string(),
                            dev_did.to_string(),
                            web_host
                        );
                        return Ok(Some(ResolvedHandshakeIdentity {
                            semantic_did: remote_did.clone(),
                            canonical_dev_did: dev_did,
                            ed25519_pk_der: exchange_key,
                            trust: RtcpIdentityTrust::DnsTxtBootstrap,
                            resolver_id: Some(format!("dns-txt:{}", web_host)),
                            address_resolution: RtcpAddressResolutionContext::without_device_info(
                                remote_did.clone(),
                                ResolveIpTargetKind::Unknown,
                                ResolveIpZoneRelation::Unknown,
                            ),
                            rtcp_port: None,
                            binds_logical_name: true,
                        }));
                    }
                } else if parse_errors.len() < 6 {
                    parse_errors.push(format!("TXT[{}] PKX is empty", idx));
                }
            }
        }

        if !parse_errors.is_empty() {
            return Err(parse_errors.join("; "));
        }

        Ok(None)
    }

    // The authority-validated target document kind. It is also used to derive
    // the address resolution scope without consulting DeviceInfo.
    fn decode_resolved_document(
        document: &EncodedDocument,
    ) -> Result<ResolvedHandshakeDocument, String> {
        let document_value = document
            .clone()
            .to_json_value()
            .map_err(|e| format!("decode resolved DID document failed: {}", e))?;
        if document_value.get("device_type").is_some() {
            let device_document = DeviceDocument::decode(document, None)
                .map_err(|e| format!("decode resolved DeviceDocument failed: {}", e))?;
            Ok(ResolvedHandshakeDocument::Device(device_document))
        } else if document_value.get("hostname").is_some() {
            let zone_document = ZoneDocument::decode(document, None)
                .map_err(|e| format!("decode resolved ZoneDocument failed: {}", e))?;
            Ok(ResolvedHandshakeDocument::Zone(zone_document))
        } else {
            Err("resolved DID document is neither DeviceDocument nor ZoneDocument".into())
        }
    }

    // The device the handshake authenticates: the target DeviceDocument, or
    // the default gateway device of a Zone target.
    fn handshake_device(target_document: &ResolvedHandshakeDocument) -> Option<&DeviceDocument> {
        match target_document {
            ResolvedHandshakeDocument::Device(device) => Some(device),
            ResolvedHandshakeDocument::Zone(zone) => zone
                .get_default_zone_gateway()
                .and_then(|gateway| zone.get_device_document(&gateway)),
        }
    }

    fn exchange_key_from_resolved_document(
        target_document: &ResolvedHandshakeDocument,
    ) -> Result<[u8; 32], String> {
        let (_, jwk) = Self::handshake_device(target_document)
            .and_then(|device| device.get_exchange_key(None))
            .ok_or_else(|| "resolved DID document has no exchange key".to_string())?;
        jwk_to_ed25519_pk(&jwk)
            .map_err(|e| format!("decode resolved Ed25519 exchange key failed: {}", e))
    }

    // The RTCP port the peer publishes in its handshake DeviceDocument.
    fn rtcp_port_from_resolved_document(
        target_document: &ResolvedHandshakeDocument,
    ) -> Option<u16> {
        Self::handshake_device(target_document)?
            .rtcp_port
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
    }

    // A published ZoneDocument names its default gateway in `oods` but usually
    // does not embed that device's document. Resolve it as
    // `did:<zone method>:<gateway>.<zone id>` under the same requirement; it
    // must belong to the Zone's owner. The weaker of both trusts applies.
    async fn complete_zone_gateway_device(
        &self,
        zone: &mut ZoneDocument,
        zone_trust: RtcpIdentityTrust,
    ) -> Result<RtcpIdentityTrust, String> {
        let gateway = zone
            .get_default_zone_gateway()
            .ok_or_else(|| format!("zone {} has no gateway OOD", zone.id.to_string()))?;
        if zone.get_device_document(&gateway).is_some() {
            return Ok(zone_trust);
        }
        let device_did = DID::new(&zone.id.method, &format!("{}.{}", gateway, zone.id.id));
        let (document, device_trust, _) = self
            .resolve_handshake_document(&device_did)
            .await
            .map_err(|e| {
                format!(
                    "resolve zone {} gateway device {} failed: {}",
                    zone.id.to_string(),
                    device_did.to_string(),
                    e
                )
            })?;
        let ResolvedHandshakeDocument::Device(device) = Self::decode_resolved_document(&document)?
        else {
            return Err(format!(
                "zone {} gateway {} did not resolve to a DeviceDocument",
                zone.id.to_string(),
                device_did.to_string()
            ));
        };
        if device.id != device_did || device.owner != zone.owner {
            return Err(format!(
                "gateway device {} (owner {}) does not belong to zone {} (owner {})",
                device.id.to_string(),
                device.owner.to_string(),
                zone.id.to_string(),
                zone.owner.to_string()
            ));
        }
        zone.devices.insert(gateway, device);
        Ok(zone_trust.min(device_trust))
    }

    fn address_resolution_for_document(
        &self,
        target_did: &DID,
        target_document: &ResolvedHandshakeDocument,
    ) -> RtcpAddressResolutionContext {
        match target_document {
            ResolvedHandshakeDocument::Device(device_document) => {
                let Some(local_zone_did) = self.this_zone_did.as_ref() else {
                    return RtcpAddressResolutionContext::without_device_info(
                        target_did.clone(),
                        ResolveIpTargetKind::Device,
                        ResolveIpZoneRelation::Unknown,
                    );
                };
                let Some(target_zone_did) = device_document.zone_did.as_ref() else {
                    return RtcpAddressResolutionContext::without_device_info(
                        target_did.clone(),
                        ResolveIpTargetKind::Device,
                        ResolveIpZoneRelation::Unknown,
                    );
                };
                if target_zone_did != local_zone_did {
                    return RtcpAddressResolutionContext::without_device_info(
                        target_did.clone(),
                        ResolveIpTargetKind::Device,
                        ResolveIpZoneRelation::CrossZone,
                    );
                }
                let Some(local_owner_did) = self.this_owner_did.as_ref() else {
                    return RtcpAddressResolutionContext::without_device_info(
                        target_did.clone(),
                        ResolveIpTargetKind::Device,
                        ResolveIpZoneRelation::Unknown,
                    );
                };
                if device_document.owner != *local_owner_did {
                    return RtcpAddressResolutionContext::without_device_info(
                        target_did.clone(),
                        ResolveIpTargetKind::Device,
                        ResolveIpZoneRelation::CrossZone,
                    );
                }

                RtcpAddressResolutionContext::verified_same_zone_device(
                    target_did.clone(),
                    local_zone_did.clone(),
                    SameZoneEvidenceSource::VerifiedHandshakeIdentity,
                )
            }
            ResolvedHandshakeDocument::Zone(zone_document) => {
                let zone_relation = match self.this_zone_did.as_ref() {
                    Some(local_zone_did) if zone_document.id == *local_zone_did => {
                        ResolveIpZoneRelation::SameZone
                    }
                    Some(_) => ResolveIpZoneRelation::CrossZone,
                    None => ResolveIpZoneRelation::Unknown,
                };
                let mut context = RtcpAddressResolutionContext::without_device_info(
                    target_did.clone(),
                    ResolveIpTargetKind::Zone,
                    zone_relation,
                );
                if zone_relation == ResolveIpZoneRelation::CrossZone {
                    context.sn_nat_direct_ipv4 =
                        RtcpAddressResolutionContext::sn_nat_direct_ipv4(zone_document);
                }
                context
            }
        }
    }

    fn authority_error_allows_txt_bootstrap(err: &NSError) -> bool {
        matches!(
            err,
            NSError::Failed(_) | NSError::InvalidState(_) | NSError::DNSProtoError(_)
        )
    }

    async fn resolve_handshake_identity(
        &self,
        remote_did: &DID,
    ) -> Result<ResolvedHandshakeIdentity, String> {
        validate_rtcp_hostname_form_did(remote_did, "rtcp handshake did")?;
        debug!(
            "resolve handshake identity for remote device {}",
            remote_did.to_string()
        );

        if let Some(exchange_key) = remote_did.get_ed25519_auth_key() {
            let canonical_dev_did = canonical_dev_did_from_ed25519_pk(&exchange_key);
            return Ok(ResolvedHandshakeIdentity {
                semantic_did: remote_did.clone(),
                canonical_dev_did,
                ed25519_pk_der: exchange_key,
                trust: RtcpIdentityTrust::KeyDid,
                resolver_id: None,
                address_resolution: RtcpAddressResolutionContext::without_device_info(
                    remote_did.clone(),
                    ResolveIpTargetKind::Device,
                    ResolveIpZoneRelation::Unknown,
                ),
                rtcp_port: None,
                binds_logical_name: false,
            });
        }

        match self.resolve_handshake_document(remote_did).await {
            Ok((document, trust, resolver_id)) => {
                let mut target_document = Self::decode_resolved_document(&document)?;
                let trust = match &mut target_document {
                    ResolvedHandshakeDocument::Zone(zone) => {
                        self.complete_zone_gateway_device(zone, trust).await?
                    }
                    ResolvedHandshakeDocument::Device(_) => trust,
                };
                let exchange_key = Self::exchange_key_from_resolved_document(&target_document)?;
                let rtcp_port = Self::rtcp_port_from_resolved_document(&target_document);
                let canonical_dev_did = canonical_dev_did_from_ed25519_pk(&exchange_key);
                let address_resolution =
                    self.address_resolution_for_document(remote_did, &target_document);
                let binds_logical_name =
                    matches!(target_document, ResolvedHandshakeDocument::Device(_));
                info!(
                    "resolved RTCP peer {} as {} with trust {} via {:?}",
                    remote_did.to_string(),
                    canonical_dev_did.to_string(),
                    trust,
                    resolver_id
                );
                Ok(ResolvedHandshakeIdentity {
                    semantic_did: remote_did.clone(),
                    canonical_dev_did,
                    ed25519_pk_der: exchange_key,
                    trust,
                    resolver_id,
                    address_resolution,
                    rtcp_port,
                    binds_logical_name,
                })
            }
            Err(primary_err) => {
                let primary_err_str = primary_err.to_string();
                warn!(
                    "resolve RTCP peer {} with {:?} policy failed: {}",
                    remote_did.to_string(),
                    self.security.peer_identity.requirement,
                    primary_err
                );
                if self.security.peer_identity.dns_txt_bootstrap
                    && remote_did.method == "web"
                    && Self::authority_error_allows_txt_bootstrap(&primary_err)
                {
                    match Self::resolve_handshake_identity_by_web_name_info(remote_did).await {
                        Ok(Some(identity)) => {
                            warn!(
                                "using non-authoritative DNS TXT bootstrap for RTCP peer {} as {}",
                                remote_did.to_string(),
                                identity.canonical_dev_did.to_string()
                            );
                            return Ok(identity);
                        }
                        Ok(None) => {
                            return Err(format!(
                                "{}; non-authoritative DNS TXT bootstrap has no DEV/PKX",
                                primary_err_str
                            ));
                        }
                        Err(fallback_err) => {
                            return Err(format!(
                                "{}; non-authoritative DNS TXT bootstrap failed: {}",
                                primary_err_str, fallback_err
                            ));
                        }
                    }
                }
                Err(primary_err_str)
            }
        }
    }

    /// 本机 / Zone locker 是 hosts 语义的强制覆盖,两种要求下都先于 method authority
    /// (Zone locker 是 Zone 级 hosts,让整个集群对同一 DID 得到一致结果;buckyos#710)。
    /// AuthorityCurrent:没有 locker 覆盖时只允许 authority 联网,要求本轮真实权威回答。
    /// TrustedSnapshot:不发普通 provider 请求,只用本机 / Zone locker 与已验证缓存。
    // TODO(cyfs-gateway#207): with_transport_policy(IndependentControlPlane) once sources declare it.
    fn handshake_resolve_opts(&self, requirement: RtcpPeerIdentityRequirement) -> ResolveOpts {
        let budget = Duration::from_secs(self.security.limits.handshake_timeout_secs.max(1));
        let opts = match requirement {
            RtcpPeerIdentityRequirement::AuthorityCurrent => ResolveOpts::default()
                .authority_only()
                .with_force_authority_query(),
            RtcpPeerIdentityRequirement::TrustedSnapshot => ResolveOpts::default().not_allow_request(),
        };
        opts.with_timeout(budget).normalize(budget)
    }

    /// 把 snapshot 准入升级为 MethodAuthorityCurrent、或从权威否定中恢复时,要的是 method
    /// authority 本身的回答:关闭两种 locker,只接受本轮真实权威回答。
    fn authority_current_opts(&self) -> ResolveOpts {
        let budget = Duration::from_secs(self.security.limits.handshake_timeout_secs.max(1));
        ResolveOpts::default()
            .authority_only()
            .without_local_lock()
            .without_zone_lock()
            .with_force_authority_query()
            .with_timeout(budget)
            .normalize(budget)
    }

    // Resolve the peer's identity document under the configured requirement.
    // RTCP peers are DeviceDocuments; a ZoneDocument (gateway device) is still
    // accepted when no device document exists for the name.
    async fn resolve_handshake_document(
        &self,
        remote_did: &DID,
    ) -> Result<(EncodedDocument, RtcpIdentityTrust, Option<String>), NSError> {
        let requirement = self.security.peer_identity.requirement;
        let opts = self.handshake_resolve_opts(requirement);
        let mut reasons = Vec::new();
        for doc_type in [DidDocType::Device, DidDocType::Zone] {
            let result = match resolve_did_ex(
                remote_did, Some(doc_type.clone()), Revision::current(), opts.clone(),
            ).await {
                Ok(result) => result,
                Err(err) => {
                    reasons.push(format!("{}#{} resolution failed: {}", remote_did.to_string(), doc_type, err));
                    let reason = reasons.join("; ");
                    return Err(match err {
                        NSError::DeadlineExceeded(_) => NSError::DeadlineExceeded(reason),
                        NSError::Cancelled(_) => NSError::Cancelled(reason),
                        NSError::Disabled(_) => NSError::Disabled(reason),
                        NSError::NotFound(_) => NSError::NotFound(reason),
                        _ => NSError::Failed(reason),
                    });
                }
            };
            if result.is_disabled() {
                reasons.push(format!("{}#{} is disabled: {}", remote_did.to_string(), doc_type, result.reason()));
                return Err(NSError::Disabled(reasons.join("; ")));
            }
            // locker 的回答是强制的(hosts 语义),不再交给 method authority。
            let choice = if result.locked {
                result.select(&Revision::current()).cloned()
            } else {
                match requirement {
                    RtcpPeerIdentityRequirement::AuthorityCurrent => {
                        select_authority_current(&result, opts.receipts())
                    }
                    RtcpPeerIdentityRequirement::TrustedSnapshot => {
                        result.select(&Revision::current()).cloned()
                    }
                }
            };
            match choice {
                Some(choice) if choice.is_valid() => {
                    let trust = if result.locked
                        || requirement == RtcpPeerIdentityRequirement::TrustedSnapshot
                    {
                        if Self::choice_from_zone_locker(&choice) {
                            RtcpIdentityTrust::TrustedZoneSnapshot
                        } else {
                            RtcpIdentityTrust::TrustedHostSnapshot
                        }
                    } else {
                        RtcpIdentityTrust::MethodAuthorityCurrent
                    };
                    return Ok((choice.doc.clone(), trust, Some(choice.source.id.clone())));
                }
                _ => {
                    if result.is_not_exist() {
                        reasons.push(format!(
                            "{}#{} is not published: {}",
                            remote_did.to_string(),
                            doc_type,
                            result.reason()
                        ));
                        // Missing is scoped to the requested type. A name may
                        // publish only a ZoneDocument with its gateway device.
                        // An explicitly invalid device is still a rejection,
                        // not permission to fall back to a different identity.
                        if doc_type == DidDocType::Device
                            && matches!(result.type_state, Some(TypeState::Missing))
                        {
                            continue;
                        }
                        // A definite "no such document" is not a transport failure.
                        return Err(NSError::NotFound(reasons.join("; ")));
                    }
                    if result.locked {
                        // A locker answered without a usable document. Its answer
                        // is final, so DNS TXT bootstrap must not override it either.
                        reasons.push(format!(
                            "{}#{} locker answer has no usable document: {}",
                            remote_did.to_string(),
                            doc_type,
                            result.reason()
                        ));
                        return Err(NSError::NotFound(reasons.join("; ")));
                    }
                    reasons.push(format!(
                        "{}#{} has no {} document: {}",
                        remote_did.to_string(),
                        doc_type,
                        match requirement {
                            RtcpPeerIdentityRequirement::AuthorityCurrent => "authority-current",
                            RtcpPeerIdentityRequirement::TrustedSnapshot => "trusted-snapshot",
                        },
                        result.reason()
                    ));
                }
            }
        }
        Err(NSError::Failed(reasons.join("; ")))
    }

    fn choice_from_zone_locker(choice: &Choice) -> bool {
        choice.source.is_zone_locker()
            || choice
                .report
                .publish_evidence
                .as_ref()
                .map_or(false, |evidence| evidence.source.starts_with("zone-locker"))
    }

    async fn resolve_remote_tunnel_identity(
        &self,
        remote_did: &DID,
    ) -> TunnelResult<ResolvedHandshakeIdentity> {
        let identity = self
            .resolve_handshake_identity(remote_did)
            .await
            .map_err(|e| {
                TunnelError::DocumentError(format!(
                    "resolve remote device {} canonical did:dev failed: {}",
                    remote_did.to_string(),
                    e
                ))
            })?;
        if identity.canonical_dev_did == self.this_device_dev_did {
            return Err(TunnelError::SelfTunnel(format!(
                "rtcp target {} resolves to this device ({}); self tunnel is not supported",
                remote_did.to_string(),
                self.this_device_dev_did.to_string()
            )));
        }
        Ok(identity)
    }

    async fn resolve_remote_tunnel_dev_did(&self, remote_did: &DID) -> TunnelResult<DID> {
        let identity = self.resolve_remote_tunnel_identity(remote_did).await?;
        let canonical_dev_did = identity.canonical_dev_did;
        if identity.semantic_did.to_string() != canonical_dev_did.to_string() {
            debug!(
                "rtcp remote {} resolved to canonical tunnel device {}",
                remote_did.to_string(),
                canonical_dev_did.to_string()
            );
        }
        Ok(canonical_dev_did)
    }

    fn format_tunnel_key(
        &self,
        remote_dev_did: &DID,
        bootstrap_stream_url: Option<&str>,
    ) -> String {
        match bootstrap_stream_url {
            Some(bootstrap_url) => format!(
                "{}_{}|bootstrap={}",
                self.this_device_dev_did.to_string(),
                remote_dev_did.to_string(),
                bootstrap_url
            ),
            None => format!(
                "{}_{}",
                self.this_device_dev_did.to_string(),
                remote_dev_did.to_string()
            ),
        }
    }

    fn validate_hello_target(
        token_to: &str,
        token_canonical_to: &str,
        hello_to_id: &str,
        _this_host: &str,
        this_dev_did: &DID,
    ) -> Result<(), String> {
        // Handshake identities use raw hostnames: they are not addresses to
        // visit and must not depend on either peer's web3 bridge config.
        let hello_to_did = DID::from_str(hello_to_id)
            .map_err(|e| format!("Hello.to_id {} is not a valid DID: {}", hello_to_id, e))?;
        // Raw hostnames omit DID paths, which RTCP does not support. Reject
        // them before conversion so an altered Hello target cannot collapse
        // to the same signed hostname.
        validate_rtcp_hostname_form_did(&hello_to_did, "Hello.to_id")?;
        let hello_to_host = hello_to_did.to_raw_host_name();
        if token_to != hello_to_host {
            return Err(format!(
                "signed token.to {} does not match Hello.to_id {}",
                token_to, hello_to_id
            ));
        }
        let canonical_to = DID::from_str(token_canonical_to).map_err(|e| {
            format!(
                "canonical_to {} is not a valid DID: {}",
                token_canonical_to, e
            )
        })?;
        if canonical_to != *this_dev_did {
            return Err(format!(
                "signed canonical_to {} is not this device {}",
                canonical_to.to_string(),
                this_dev_did.to_string()
            ));
        }

        // A semantic alias need not be configured as this stack's local DID.
        // Its signed canonical binding above is the authoritative target
        // check; the initiator will additionally verify HelloAck using the
        // key from which canonical_to was derived.
        Ok(())
    }

    fn validate_hello_signed_bindings(
        claims: &TunnelTokenPayload,
        hello: &RTcpHelloBody,
    ) -> Result<(), String> {
        let hello_from = DID::from_str(&hello.from_id)
            .map_err(|e| format!("invalid Hello.from_id {}: {}", hello.from_id, e))?
            .to_raw_host_name();
        if claims.from != hello_from {
            return Err(format!(
                "token.from {} does not match Hello.from_id {}",
                claims.from, hello.from_id
            ));
        }
        if claims.listen_port != hello.my_port {
            return Err(format!(
                "signed listen_port {} does not match Hello.my_port {}",
                claims.listen_port, hello.my_port
            ));
        }
        Ok(())
    }

    fn record_direct_attempt_outcome(
        local_addr: Option<SocketAddr>,
        remote_addr: SocketAddr,
        outcome: ConnectionOutcome,
    ) {
        let Some(local_addr) = local_addr else {
            return;
        };

        if let Err(e) = record_connection_outcome(local_addr.ip(), remote_addr, outcome) {
            debug!(
                "record direct RTCP attempt outcome {} -> {} failed: {}",
                local_addr, remote_addr, e
            );
        }
    }

    async fn create_direct_tunnel_attempt(
        &self,
        remote_stack: &RTcpTargetStackEP,
        responder_identity: &ResolvedHandshakeIdentity,
        remote_addr: SocketAddr,
    ) -> Result<DirectTunnelAttempt, String> {
        let remote_device_id = responder_identity.semantic_did.to_string();
        debug!(
            "Will open tunnel to {}, remote addr is {}",
            remote_device_id, remote_addr
        );

        let tunnel_stream =
            timeout(DIRECT_TCP_CONNECT_TIMEOUT, TcpStream::connect(remote_addr)).await;
        let mut tunnel_stream = match tunnel_stream {
            Ok(Ok(stream)) => stream,
            Ok(Err(connect_err)) => {
                if connect_err.kind() == std::io::ErrorKind::ConnectionRefused {
                    warn!(
                        "connect to {} refused when opening tunnel to {} (did resolved, but rtcp port {} is unreachable/refused)",
                        remote_addr, remote_device_id, remote_stack.stack_port
                    );
                } else {
                    warn!("connect to {} error: {}", remote_addr, connect_err);
                }
                return Err(format!("{} => {}", remote_addr, connect_err));
            }
            Err(_) => {
                return Err(format!(
                    "{} => tcp connect timed out after {:?}",
                    remote_addr, DIRECT_TCP_CONNECT_TIMEOUT
                ));
            }
        };
        if let Err(e) = Self::configure_tcp_keepalive(&tunnel_stream) {
            debug!("cannot configure TCP keepalive for {}: {}", remote_addr, e);
        }
        crate::enable_tcp_nodelay(&tunnel_stream);

        let local_addr = tunnel_stream.local_addr().ok();
        let peer_addr = tunnel_stream.peer_addr().ok();

        let state = self
            .generate_tunnel_token_for_identity(responder_identity.clone())
            .map_err(|e| {
                let msg = format!("generate tunnel token error: {}, {}", remote_device_id, e);
                error!("{}", msg);
                msg
            })?;
        let responder_trust = state.responder_trust;
        let responder_canonical_did = DID::from_str(&state.responder_canonical_did)
            .map_err(|e| format!("invalid canonical responder DID: {}", e))?;
        let initiator_did = self.this_device_did.to_raw_host_name();

        let addr: SocketAddr = self.bind_addr.parse().unwrap();
        let hello_package = RTcpHelloPackage::new(
            0,
            self.this_device_did.to_string(),
            remote_device_id.clone(),
            addr.port(),
            Some(state.token.clone()),
            self.this_device_doc_jwt.clone(),
        );
        let hello_started_at = Instant::now();
        let send_result =
            RTcpTunnelPackage::send_package(Pin::new(&mut tunnel_stream), hello_package).await;
        if let Err(send_err) = send_result {
            warn!("send hello package to {} error:{}", remote_addr, send_err);
            Self::record_direct_attempt_outcome(
                local_addr,
                remote_addr,
                ConnectionOutcome::Unreachable,
            );
            return Err(format!(
                "{} => send hello package error: {}",
                remote_addr, send_err
            ));
        }

        // v4 key confirmation: read plaintext HelloAck, verify the
        // responder's signed ack token, derive session keys via HKDF,
        // wrap the stream, then send the AEAD-protected confirm. A
        // direct attempt only wins after this completes.
        let bearing: RTcpBearingStream = Box::new(tunnel_stream);
        let (encrypted_stream, aes_key) =
            match initiator_complete_handshake(bearing, state, &initiator_did).await {
                Ok(v) => v,
                Err(e) => {
                    warn!("key confirmation to {} error: {}", remote_addr, e);
                    let outcome = if e.is_timeout() {
                        ConnectionOutcome::Timeout {
                            elapsed: hello_started_at.elapsed(),
                        }
                    } else {
                        ConnectionOutcome::Unreachable
                    };
                    Self::record_direct_attempt_outcome(local_addr, remote_addr, outcome);
                    return Err(format!("{} => key confirmation error: {}", remote_addr, e));
                }
            };

        Self::record_direct_attempt_outcome(
            local_addr,
            remote_addr,
            ConnectionOutcome::Success {
                rtt: hello_started_at.elapsed(),
                layer: MeasurementLayer::Application,
            },
        );

        let tunnel = RTcpTunnel::new(
            self.stream_helper.clone(),
            self.this_device_did.clone(),
            remote_stack,
            responder_identity.address_resolution.clone(),
            true,
            encrypted_stream,
            peer_addr,
            None,
            aes_key,
            &self.security,
            self.listener.clone(),
            self.runtime_tasks.read().unwrap().clone(),
        );
        tunnel.set_identity(&responder_canonical_did, responder_trust);
        Ok(DirectTunnelAttempt {
            remote_addr,
            tunnel,
        })
    }

    pub fn new(
        this_device_did: DID,
        bind_addr: String,
        private_key_pkcs8_bytes: Option<[u8; 48]>,
        this_device_doc_jwt: Option<String>,
        listener: RTcpListenerRef,
    ) -> RTcpInner {
        // v4 handshake: the device's long-term Ed25519 key is used only
        // to sign Hello / HelloAck JWTs. ECDH is run between freshly-
        // generated ephemeral X25519 keys on each side, so there is no
        // long-term X25519 secret to keep around any more. Dropping the
        // static X25519 key gives session forward secrecy against future
        // Ed25519 key exposure.
        let this_device_ed25519_sk = private_key_pkcs8_bytes
            .as_ref()
            .map(|bytes| EncodingKey::from_ed_der(bytes));
        let this_device_dev_did = private_key_pkcs8_bytes
            .as_ref()
            .map(|bytes| DID::new("dev", &encode_ed25519_pkcs8_sk_to_pk(bytes)))
            .unwrap_or_else(|| {
                if this_device_did.method != "dev" {
                    warn!(
                        "rtcp {} has no private key; tunnel key local side cannot be canonicalized to did:dev",
                        this_device_did.to_string()
                    );
                }
                this_device_did.clone()
            });
        let local_device_document = this_device_doc_jwt.as_ref().and_then(|jwt| {
            DeviceDocument::decode(&EncodedDocument::Jwt(jwt.clone()), None)
                .map_err(|e| {
                    warn!(
                        "cannot inspect local RTCP device document for admission anchors: {}",
                        e
                    )
                })
                .ok()
        });
        let this_owner_did = local_device_document
            .as_ref()
            .map(|document| document.owner.clone());
        let this_zone_did = local_device_document
            .as_ref()
            .and_then(|document| document.zone_did.clone());
        let security = RtcpSecurityConfig::default();

        let result = RTcpInner {
            tunnel_map: RTcpTunnelMap::new(),
            stream_helper: RTcpStreamBuildHelper::new(),

            listener,
            bind_addr,
            reuse_address: crate::stack::DEFAULT_TCP_REUSE_ADDRESS,
            this_device_did,
            this_device_dev_did,
            this_device_ed25519_sk, //for sign tunnel token
            this_device_doc_jwt,
            this_owner_did,
            this_zone_did,
            pending_handshakes: Arc::new(Semaphore::new(security.limits.max_pending_handshakes)),
            handshake_rates: Arc::new(Mutex::new(HashMap::new())),
            security,
            authority_confirmation_slots: Arc::new(Semaphore::new(16)),
            tunnel_manager: None,
            nonce_cache: NonceCache::new(),
            create_flights: RTcpCreateFlights::default(),
            peer_identities: crate::RevalidatingCache::new(
                PEER_IDENTITY_FRESH_FOR,
                PEER_IDENTITY_USABLE_FOR,
                PEER_IDENTITY_CACHE_CAPACITY,
            ),
            runtime_tasks: std::sync::RwLock::new(std::sync::Weak::new()),
            cleanup_tasks: Arc::new(RTcpCleanupTasks::new()),
        };
        return result;
    }

    fn fresh_ephemeral() -> (EphemeralSecret, [u8; 32], String) {
        let secret = EphemeralSecret::random();
        let public = PublicKey::from(&secret);
        let public_bytes = public.to_bytes();
        let public_hex: String = public.encode_hex();
        (secret, public_bytes, public_hex)
    }

    fn fresh_nonce_hex() -> String {
        let mut nonce_bytes = [0u8; 16];
        rand::rng().fill(&mut nonce_bytes);
        nonce_bytes.encode_hex()
    }

    fn sign_jwt<T: serde::Serialize>(
        ed25519_sk: &EncodingKey,
        payload: &T,
    ) -> Result<String, TunnelError> {
        let payload_value = serde_json::to_value(payload)
            .map_err(|e| TunnelError::ReasonError(format!("encode jwt payload error:{}", e)))?;
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = None;
        header.typ = None;
        encode(&header, &payload_value, ed25519_sk)
            .map_err(|e| TunnelError::ReasonError(format!("sign jwt error:{}", e)))
    }

    // Generate the initiator's Hello token (signed JWT carrying the
    // initiator's *ephemeral* X25519 public key). Also resolves the
    // responder's long-term Ed25519 verifying key here so the same key
    // can be used to verify HelloAck without a second resolve round-trip.
    async fn generate_tunnel_token(
        &self,
        remote_hostname: String,
    ) -> Result<InitiatorHandshakeState, TunnelError> {
        let remote_did = DID::from_str(remote_hostname.as_str()).map_err(|op| {
            TunnelError::DocumentError(format!("invalid remote device is not did: {}", op))
        })?;

        let responder_identity =
            self.resolve_handshake_identity(&remote_did)
                .await
                .map_err(|op| {
                    let msg = format!(
                        "cann't resolve remote device {} ed25519 verifying key: {}",
                        remote_hostname.as_str(),
                        op
                    );
                    error!("{}", msg);
                    TunnelError::DocumentError(msg)
                })?;
        self.generate_tunnel_token_for_identity(responder_identity)
    }

    fn generate_tunnel_token_for_identity(
        &self,
        responder_identity: ResolvedHandshakeIdentity,
    ) -> Result<InitiatorHandshakeState, TunnelError> {
        let ed25519_sk = self.this_device_ed25519_sk.as_ref().ok_or_else(|| {
            TunnelError::DocumentError("this device ed25519 sk is none".to_string())
        })?;
        let responder_did = responder_identity.semantic_did.to_raw_host_name();
        let responder_ed25519_pk_der = responder_identity.ed25519_pk_der.to_vec();
        let responder_canonical_did = responder_identity.canonical_dev_did.to_string();
        let responder_trust = responder_identity.trust;

        let (my_secret, my_public_bytes, my_public_hex) = Self::fresh_ephemeral();

        // v4: embed a fresh 16-byte random nonce and use a short exp
        // (default 60s). The responder keeps a nonce cache for the exp
        // window, so any captured token cannot be replayed as-is to stand
        // up a second tunnel. An attacker that replays an already-used
        // token will be rejected at the nonce check even before the key-
        // confirmation handshake kicks in.
        let nonce_hex = Self::fresh_nonce_hex();

        let now = buckyos_get_unix_timestamp();
        let listen_port = self
            .bind_addr
            .parse::<SocketAddr>()
            .map_err(|e| TunnelError::ReasonError(format!("invalid local RTCP bind: {}", e)))?
            .port();
        let tunnel_token_payload = TunnelTokenPayload {
            aud: RTCP_HELLO_AUD.to_string(),
            to: responder_did.clone(),
            canonical_to: responder_canonical_did.clone(),
            from: self.this_device_did.to_raw_host_name(),
            listen_port,
            xpub: my_public_hex.clone(),
            iat: now,
            exp: now + TUNNEL_TOKEN_EXP_SECS,
            nonce: nonce_hex.clone(),
        };
        debug!(
            "generated v4 hello token for {} -> {} ({})",
            tunnel_token_payload.from, tunnel_token_payload.to, tunnel_token_payload.canonical_to
        );
        let tunnel_token = Self::sign_jwt(ed25519_sk, &tunnel_token_payload)?;

        Ok(InitiatorHandshakeState {
            token: tunnel_token,
            my_secret,
            my_xpub_bytes: my_public_bytes,
            my_xpub_hex: my_public_hex,
            my_nonce_hex: nonce_hex,
            responder_ed25519_pk_der,
            initiator_canonical_did: self.this_device_dev_did.to_string(),
            responder_did,
            responder_canonical_did,
            responder_trust,
        })
    }

    // Generate the responder's HelloAck JWT, binding the responder's
    // fresh ephemeral X25519 public key to the initiator's `peer_pub_hex`
    // from the Hello (so the ack can't be spliced into a different
    // session).
    async fn generate_ack_token(
        &self,
        initiator_hostname: &str,
        peer_pub_hex: &str,
        responder_semantic_did: &str,
    ) -> Result<(String, EphemeralSecret, [u8; 32], String), TunnelError> {
        let ed25519_sk = self.this_device_ed25519_sk.as_ref().ok_or_else(|| {
            TunnelError::DocumentError("this device ed25519 sk is none".to_string())
        })?;
        let (my_secret, my_public_bytes, my_public_hex) = Self::fresh_ephemeral();
        let nonce_hex = Self::fresh_nonce_hex();

        let now = buckyos_get_unix_timestamp();
        let payload = TunnelAckTokenPayload {
            aud: RTCP_HELLO_ACK_AUD.to_string(),
            to: initiator_hostname.to_owned(),
            from: responder_semantic_did.to_owned(),
            xpub: my_public_hex,
            peer_xpub: peer_pub_hex.to_owned(),
            iat: now,
            exp: now + TUNNEL_TOKEN_EXP_SECS,
            nonce: nonce_hex.clone(),
        };
        let token = Self::sign_jwt(ed25519_sk, &payload)?;
        Ok((token, my_secret, my_public_bytes, nonce_hex))
    }

    fn jwt_validation_for(aud: &str) -> Validation {
        // Explicit leeway pinned to JWT_LEEWAY_SECS so the nonce-cache
        // retention window stays aligned with the signature acceptance
        // window (see the v4 anti-replay contract).
        let mut validation = Validation::new(Algorithm::EdDSA);
        validation.leeway = JWT_LEEWAY_SECS;
        validation.set_audience(&[aud]);
        validation.set_required_spec_claims(&["exp", "iat", "aud"]);
        validation
    }

    fn validate_token_times(iat: u64, exp: u64) -> Result<(), TunnelError> {
        let now = buckyos_get_unix_timestamp();
        if exp < iat {
            return Err(TunnelError::DocumentError(
                "token exp is earlier than iat".to_string(),
            ));
        }
        if exp.saturating_sub(iat) > TUNNEL_TOKEN_EXP_SECS {
            return Err(TunnelError::DocumentError(format!(
                "token lifetime exceeds {} seconds",
                TUNNEL_TOKEN_EXP_SECS
            )));
        }
        if iat > now.saturating_add(JWT_LEEWAY_SECS) {
            return Err(TunnelError::DocumentError(
                "token iat is too far in the future".to_string(),
            ));
        }
        Ok(())
    }

    // Verify a Hello token's JWT signature, audience, and `from` binding.
    // Does NOT touch any X25519 secret; the ephemeral DH is finished by
    // the caller after it generates its own ephemeral key for HelloAck.
    fn verify_hello_token(
        token: &str,
        from_public_key: &DecodingKey,
        expected_from: Option<&str>,
    ) -> Result<([u8; 32], TunnelTokenPayload), TunnelError> {
        let validation = Self::jwt_validation_for(RTCP_HELLO_AUD);
        let decoded = decode::<TunnelTokenPayload>(token, from_public_key, &validation)
            .map_err(|e| TunnelError::DocumentError(format!("decode hello token error:{}", e)))?;
        let payload = decoded.claims;
        Self::validate_token_times(payload.iat, payload.exp)?;
        if let Some(expected_from) = expected_from {
            if payload.from != expected_from {
                return Err(TunnelError::DocumentError(format!(
                    "hello token from {} not match expected {}",
                    payload.from, expected_from
                )));
            }
        }
        let xpub_bytes = decode_x25519_pub_hex(&payload.xpub)?;
        Ok((xpub_bytes, payload))
    }

    // Verify HelloAck JWT: signature against responder's Ed25519 key,
    // `aud`, `from`/`to` binding, and -- crucially -- that `peer_xpub`
    // matches the initiator's ephemeral public key from this same
    // handshake. Without that last check, an attacker could splice an
    // ack from any past or parallel session that the same responder
    // signed.
    fn verify_ack_token(
        token: &str,
        responder_public_key: &DecodingKey,
        expected_from: &str,
        expected_to: &str,
        expected_peer_xpub_hex: &str,
    ) -> Result<([u8; 32], TunnelAckTokenPayload), TunnelError> {
        let validation = Self::jwt_validation_for(RTCP_HELLO_ACK_AUD);
        let decoded = decode::<TunnelAckTokenPayload>(token, responder_public_key, &validation)
            .map_err(|e| TunnelError::DocumentError(format!("decode ack token error:{}", e)))?;
        let payload = decoded.claims;
        Self::validate_token_times(payload.iat, payload.exp)?;
        if payload.from != expected_from {
            return Err(TunnelError::DocumentError(format!(
                "ack token from {} not match expected {}",
                payload.from, expected_from
            )));
        }
        if payload.to != expected_to {
            return Err(TunnelError::DocumentError(format!(
                "ack token to {} not match expected {}",
                payload.to, expected_to
            )));
        }
        if payload.peer_xpub != expected_peer_xpub_hex {
            return Err(TunnelError::DocumentError(
                "ack token peer_xpub not match initiator's ephemeral key (replay/splice)"
                    .to_string(),
            ));
        }
        let xpub_bytes = decode_x25519_pub_hex(&payload.xpub)?;
        Ok((xpub_bytes, payload))
    }

    // A definite verification rejection may never degrade to anonymous
    // KeyDid admission. Only resolver/dependency unavailability (validity
    // unknown) is eligible, and only when inbound_admission.anonymous is
    // explicitly Allow.
    fn is_definite_verify_rejection(report: &VerifyResult) -> bool {
        report.validity == Validity::Invalid
    }

    // RTCP owns anti-rollback admission policy.  A valid document is still
    // unusable when it is older than this Host/Zone's accepted best, conflicts
    // at the same iat (`conflict`), or a fresh authority receipt identifies
    // another current document.  Missing/Invalid authority status remains
    // eligible for the bootstrap/offline behavior used by unpublished logical
    // DeviceDocuments: a valid signed candidate becomes best without being
    // published.
    fn freshness_rejection(report: &VerifyResult) -> Option<String> {
        if let Some(conflict) = report.conflict.as_ref() {
            return Some(format!(
                "candidate {:?} conflicts with verified {:?} at the same iat",
                report.revision, conflict
            ));
        }
        if !report.is_valid() {
            return None;
        }
        if !report.success(&Revision::current()) {
            return Some(format!(
                "candidate {:?} is older than the accepted best document",
                report.revision
            ));
        }
        None
    }

    // Authority receipts gathered during a verification round.  `latest` is the
    // revision the authority currently publishes (None when the authority did
    // not answer); `negative` is a terminal authority state.
    fn authority_receipt_summary(
        opts: &ResolveOpts,
        did: &DID,
    ) -> (Option<DocRevision>, bool, bool) {
        let receipts = opts.receipts().authority_receipts(did, &DidDocType::Device);
        let mut latest = None;
        let mut negative = false;
        let mut answered = false;
        for receipt in receipts {
            let Some(info) = receipt.answer.publish_info.as_ref() else {
                continue;
            };
            if info.simulated {
                continue;
            }
            answered = true;
            if info.is_disabled() {
                negative = true;
            }
            if let Some(revision) = info.latest_revision() {
                latest = Some(revision);
            }
        }
        (latest, negative, answered)
    }

    // A remembered authority Negative is fail-closed. Recovery is deliberately
    // synchronous and exceptional: only a fresh RemoteAuthority answer whose
    // exact DocRevision matches the presented candidate may clear it.
    // The normal LocalAndZone path is not allowed to clear or age out this
    // state, even if name-client's surrounding cache state changes.
    async fn recover_negative_authority_candidate(
        &self,
        logical_did: &DID,
        candidate_jwt: &str,
    ) -> Result<(), TunnelError> {
        let identity_key = logical_did.to_string();
        let Some(negative) = self
            .tunnel_map
            .authority_negative_snapshot(&identity_key)
            .await
        else {
            return Ok(());
        };

        let candidate_document = EncodedDocument::Jwt(candidate_jwt.to_string());
        let candidate_revision = DocRevision::of(&candidate_document).ok_or_else(|| {
            TunnelError::DocumentError(format!(
                "authority Negative recovery candidate {} has no document revision",
                identity_key
            ))
        })?;
        info!(
            "RTCP authority Negative recovery check for {} revision {:?}: state at {}, reason {}",
            identity_key, candidate_revision, negative.completed_at, negative.reason
        );

        let permit = self
            .authority_confirmation_slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| {
                TunnelError::DocumentError(format!(
                    "authority recovery unavailable for {}: confirmation slots closed",
                    identity_key
                ))
            })?;
        let _permit = permit;
        let opts = self.authority_current_opts();
        let result = resolve_did_ex(
            logical_did,
            Some(DidDocType::Device),
            Revision::current(),
            opts.clone(),
        )
        .await
        .map_err(|err| {
            TunnelError::DocumentError(format!(
                "authority recovery for {} failed: {}; Negative remains active",
                identity_key, err
            ))
        })?;

        let Some(current) = select_authority_current(&result, opts.receipts()) else {
            return Err(TunnelError::DocumentError(format!(
                "authority recovery for {} returned no authority-current document: {}",
                identity_key,
                result.reason()
            )));
        };
        let authority_revision = current.revision.clone();
        if authority_revision != candidate_revision {
            return Err(TunnelError::DocumentError(format!(
                "authority Negative rejects {} candidate revision {:?}; Current revision is {:?}",
                identity_key, candidate_revision, authority_revision
            )));
        }

        if !self
            .tunnel_map
            .clear_authority_negative_if_current(
                &identity_key,
                negative.generation,
                &candidate_revision,
                buckyos_get_unix_timestamp(),
            )
            .await
        {
            return Err(TunnelError::DocumentError(format!(
                "authority state changed while recovering {}; retry required",
                identity_key
            )));
        }
        Ok(())
    }

    // verify_document already promoted the admitted document to name-client's
    // best; this step only hands the verified identity to the tunnel index.
    fn commit_verified_cache_entry(
        entry: Option<PendingVerifiedCacheEntry>,
    ) -> NSResult<Option<(VerifiedTunnelIdentity, VerifiedCommitOutcome)>> {
        let Some(entry) = entry else {
            return Ok(None);
        };
        Ok(Some((entry.identity, VerifiedCommitOutcome::Accepted)))
    }

    fn parse_source_candidate(
        &self,
        hello_body: &RTcpHelloBody,
    ) -> Result<(DID, [u8; 32], Option<DeviceDocument>), TunnelError> {
        let from_did = DID::from_str(hello_body.from_id.as_str()).map_err(|e| {
            TunnelError::DocumentError(format!(
                "hello from_id {} is not a valid DID: {}",
                hello_body.from_id, e
            ))
        })?;
        validate_rtcp_hostname_form_did(&from_did, "rtcp hello from_id")
            .map_err(TunnelError::DocumentError)?;

        if let Some(device_doc_jwt) = hello_body.device_doc_jwt.as_ref() {
            let document =
                DeviceDocument::decode(&EncodedDocument::Jwt(device_doc_jwt.clone()), None)
                    .map_err(|e| {
                        TunnelError::DocumentError(format!(
                            "parse candidate device_doc_jwt failed: {}",
                            e
                        ))
                    })?;
            if document.id.to_string() != hello_body.from_id {
                return Err(TunnelError::DocumentError(format!(
                    "hello from_id {} not match device_doc_jwt id {}",
                    hello_body.from_id,
                    document.id.to_string()
                )));
            }
            if self.security.inbound_admission.named_min_relation == RtcpNamedMinRelation::SameZone
            {
                let expected_owner = self.this_owner_did.as_ref().ok_or_else(|| {
                    TunnelError::DocumentError(
                        "same_zone admission requires a local owner anchor".to_string(),
                    )
                })?;
                if document.owner != *expected_owner {
                    return Err(TunnelError::DocumentError(format!(
                        "candidate owner {} does not match local owner {}",
                        document.owner.to_string(),
                        expected_owner.to_string()
                    )));
                }
            }
            let default_key = document.get_default_key().ok_or_else(|| {
                TunnelError::DocumentError("device_doc_jwt missing default key".to_string())
            })?;
            let key = jwk_to_ed25519_pk(&default_key).map_err(|e| {
                TunnelError::DocumentError(format!(
                    "decode candidate device_doc_jwt public key failed: {}",
                    e
                ))
            })?;
            return Ok((from_did, key, Some(document)));
        }

        if from_did.method != "dev" {
            return Err(TunnelError::DocumentError(format!(
                "hello from_id {} is a logical name (not did:dev), device_doc_jwt is required",
                hello_body.from_id
            )));
        }
        let key = from_did.get_ed25519_auth_key().ok_or_else(|| {
            TunnelError::DocumentError(format!(
                "did:dev {} does not contain a valid Ed25519 key",
                from_did.to_string()
            ))
        })?;
        Ok((from_did, key, None))
    }

    fn trust_from_verified(report: &VerifyResult) -> RtcpIdentityTrust {
        let authority_current = report.authority_receipt.is_some()
            && report.is_published
            && report
                .publish_evidence
                .as_ref()
                .map_or(false, |evidence| !evidence.simulated);
        if authority_current {
            return RtcpIdentityTrust::MethodAuthorityCurrent;
        }
        let from_zone = report
            .publish_evidence
            .as_ref()
            .map_or(false, |evidence| evidence.source.starts_with("zone-locker"))
            || report
                .source_id
                .as_deref()
                .map_or(false, |id| id.starts_with("zone-locker"));
        if from_zone {
            RtcpIdentityTrust::TrustedZoneSnapshot
        } else {
            RtcpIdentityTrust::TrustedHostSnapshot
        }
    }

    // The owner this verification actually relied on: the current OwnerDocument
    // dependency for signed candidates, or the document's declared owner when
    // an authority/trust source anchored the body.  Never the bare payload.
    fn verified_owner(device_document: &DeviceDocument, report: &VerifyResult) -> Option<DID> {
        if let Some(dependency) = report
            .dependencies
            .iter()
            .find(|dependency| dependency.role == DependencyRole::CurrentOwner)
        {
            return Some(dependency.did.clone());
        }
        if !report.is_valid() {
            return None;
        }
        // name-client 给出的可信绑定(权威 owner 绑定或名字结构 owner)。
        if let Some(binding) = report.owner_binding.as_ref() {
            return Some(binding.clone());
        }
        // 权威当前发布记录精确锚定了输入(未走 owner 递归),或 authority / trust
        // 来源免签放行:owner 由该已锚定文档声明。
        let authority_anchored = report.is_published
            && report
                .publish_evidence
                .as_ref()
                .map_or(false, |evidence| !evidence.simulated);
        if authority_anchored
            || matches!(
                report.source_tier,
                Some(SourceTier::Authority) | Some(SourceTier::Trust)
            )
        {
            return Some(device_document.owner.clone());
        }
        None
    }

    fn validate_named_relation(
        &self,
        device_document: &DeviceDocument,
        report: &VerifyResult,
    ) -> Result<(), TunnelError> {
        let subject = device_document.id.to_string();
        match self.security.inbound_admission.named_min_relation {
            RtcpNamedMinRelation::Any => Ok(()),
            RtcpNamedMinRelation::KnownOwner => {
                if Self::verified_owner(device_document, report).is_none() {
                    return Err(TunnelError::DocumentError(format!(
                        "verified identity {} has no trusted owner evidence",
                        subject
                    )));
                }
                Ok(())
            }
            RtcpNamedMinRelation::SameZone => {
                let expected_owner = self.this_owner_did.as_ref().ok_or_else(|| {
                    TunnelError::DocumentError(
                        "same_zone admission requires a local owner anchor".to_string(),
                    )
                })?;
                let expected_zone = self.this_zone_did.as_ref().ok_or_else(|| {
                    TunnelError::DocumentError(
                        "same_zone admission requires a local zone anchor".to_string(),
                    )
                })?;
                if Self::verified_owner(device_document, report).as_ref() != Some(expected_owner)
                    || device_document.zone_did.as_ref() != Some(expected_zone)
                {
                    return Err(TunnelError::DocumentError(format!(
                        "verified identity {} is outside local owner/zone",
                        subject
                    )));
                }
                Ok(())
            }
        }
    }

    async fn resolve_source_device_info(
        &self,
        hello_body: &RTcpHelloBody,
        from_did: &DID,
        candidate_key: [u8; 32],
        candidate_document: Option<&DeviceDocument>,
    ) -> Result<VerifiedSourceDevice, TunnelError> {
        let canonical_dev_did = canonical_dev_did_from_ed25519_pk(&candidate_key);
        let from_public_key = DecodingKey::from_ed_der(&candidate_key);

        let Some(device_doc_jwt) = hello_body.device_doc_jwt.as_ref() else {
            return self.admit_without_named_identity(
                hello_body,
                canonical_dev_did,
                from_public_key,
                candidate_document,
                "peer presented no device_doc_jwt".to_string(),
            );
        };

        // Inbound hello is attacker-triggerable: never fan out provider requests
        // from here (TODO D3).  Zone locker and verified cache remain allowed.
        let budget = Duration::from_secs(self.security.limits.handshake_timeout_secs.max(1));
        let opts = ResolveOpts::default()
            .not_allow_request()
            .with_timeout(budget);
        let candidate = EncodedDocument::Jwt(device_doc_jwt.clone());
        let report = match verify_document(
            from_did,
            Some(DidDocType::Device),
            &candidate,
            Revision::current(),
            opts,
        )
        .await
        {
            Ok(report) => report,
            Err(err) => {
                return self.admit_without_named_identity(
                    hello_body,
                    canonical_dev_did,
                    from_public_key,
                    candidate_document,
                    format!("verify_document failed: {}", err),
                );
            }
        };
        if Self::is_definite_verify_rejection(&report) {
            return Err(TunnelError::DocumentError(format!(
                "verify device_doc_jwt for {} rejected: {}",
                hello_body.from_id,
                report.reason()
            )));
        }
        if !report.is_valid() {
            return self.admit_without_named_identity(
                hello_body,
                canonical_dev_did,
                from_public_key,
                candidate_document,
                report.reason(),
            );
        }
        if let Some(reason) = Self::freshness_rejection(&report) {
            return Err(TunnelError::DocumentError(format!(
                "device_doc_jwt for {} rejected by freshness policy: {}",
                hello_body.from_id, reason
            )));
        }
        let device_doc = DeviceDocument::decode(&candidate, None).map_err(|e| {
            TunnelError::DocumentError(format!(
                "verified device_doc_jwt for {} is not a DeviceDocument: {}",
                hello_body.from_id, e
            ))
        })?;
        if device_doc.id.to_string() != hello_body.from_id || device_doc.id != *from_did {
            return Err(TunnelError::DocumentError(format!(
                "hello from_id {} not match verified device document id {}",
                hello_body.from_id,
                device_doc.id.to_string()
            )));
        }
        let document_revision = report.revision.clone().ok_or_else(|| {
            TunnelError::DocumentError(format!(
                "verified device document {} has no revision",
                hello_body.from_id
            ))
        })?;
        let verified_key = device_doc
            .get_default_key()
            .ok_or_else(|| {
                TunnelError::DocumentError(
                    "verified device document missing default key".to_string(),
                )
            })
            .and_then(|jwk| {
                jwk_to_ed25519_pk(&jwk).map_err(|e| {
                    TunnelError::DocumentError(format!(
                        "decode verified device public key failed: {}",
                        e
                    ))
                })
            })?;
        if verified_key != candidate_key {
            return Err(TunnelError::DocumentError(
                "verified device key differs from possession key".to_string(),
            ));
        }

        self.validate_named_relation(&device_doc, &report)?;

        let mut identity_trust = Self::trust_from_verified(&report);
        if self
            .tunnel_map
            .authority_confirmed_revision(&hello_body.from_id, &document_revision)
            .await
        {
            identity_trust = RtcpIdentityTrust::MethodAuthorityCurrent;
        }
        let verified_owner = Self::verified_owner(&device_doc, &report);
        let zone_relation = match (self.this_owner_did.as_ref(), self.this_zone_did.as_ref()) {
            (Some(owner), Some(zone))
                if verified_owner.as_ref() == Some(owner)
                    && device_doc.zone_did.as_ref() == Some(zone) =>
            {
                ResolveIpZoneRelation::SameZone
            }
            (Some(_), Some(_)) => ResolveIpZoneRelation::CrossZone,
            _ => ResolveIpZoneRelation::Unknown,
        };
        let verified_cache_entry = Some(PendingVerifiedCacheEntry {
            did: device_doc.id.clone(),
            document: candidate,
            identity: VerifiedTunnelIdentity {
                logical_did: device_doc.id.to_string(),
                canonical_dev_did: canonical_dev_did.to_string(),
                document_revision,
            },
        });
        Ok(VerifiedSourceDevice {
            source_device_id: device_doc.id.to_string(),
            canonical_dev_did: canonical_dev_did.clone(),
            source_device_info: Some(RTcpSourceDeviceInfo {
                device_doc_jwt: Some(device_doc_jwt.clone()),
                name: Some(device_doc.name.clone()),
                owner: verified_owner.map(|did| did.to_string()),
                zone_did: device_doc.zone_did.map(|did| did.to_string()),
                identity_trust: Some(identity_trust),
                canonical_device_id: Some(canonical_dev_did.to_string()),
            }),
            public_key: from_public_key,
            identity_trust,
            zone_relation,
            verified_cache_entry,
        })
    }

    // Verification unavailable (not a definite rejection): admit only the
    // canonical key with KeyDid trust when anonymous admission is allowed.
    fn admit_without_named_identity(
        &self,
        hello_body: &RTcpHelloBody,
        canonical_dev_did: DID,
        from_public_key: DecodingKey,
        candidate_document: Option<&DeviceDocument>,
        reason: String,
    ) -> Result<VerifiedSourceDevice, TunnelError> {
        if self.security.inbound_admission.anonymous == RtcpAnonymousAdmission::Allow {
            info!(
                "RTCP named identity {} verification unavailable; admit only canonical key {} with KeyDid trust: {}",
                hello_body.from_id,
                canonical_dev_did.to_string(),
                reason
            );
            let _ = candidate_document;
            return Ok(VerifiedSourceDevice {
                source_device_id: canonical_dev_did.to_string(),
                canonical_dev_did,
                source_device_info: None,
                public_key: from_public_key,
                identity_trust: RtcpIdentityTrust::KeyDid,
                zone_relation: ResolveIpZoneRelation::Unknown,
                verified_cache_entry: None,
            });
        }
        Err(TunnelError::DocumentError(format!(
            "verify device_doc_jwt for {} unavailable and anonymous admission is rejected: {}",
            hello_body.from_id, reason
        )))
    }

    // v4 session-key derivation. Replaces the old SHA256(shared_secret)
    // construction with a real HKDF-Extract+Expand and binds the output
    // to the full handshake context, including:
    //   - protocol identifier ("buckyos-rtcp-v4") for domain separation,
    //     so the same Ed25519/X25519 keys can be safely reused by a future
    //     non-RTCP protocol without producing a colliding key.
    //   - both DIDs, both ephemeral public keys, and both nonces, so
    //     mismatched / replayed ack tokens that somehow pass signature
    //     checks still produce a key the peer cannot reproduce.
    //
    // Two independent keys are expanded from the same PRK -- the AES key
    // and the IV salt -- so the IV is no longer derived from a public key
    // prefix (the old construction was vulnerable to nonce-reuse if the
    // initiator's RNG ever produced a colliding ephemeral, since the same
    // ephemeral controlled both the key and the IV).
    fn derive_session_secrets(
        my_secret: EphemeralSecret,
        peer_pub_bytes: [u8; 32],
        initiator_did: &str,
        responder_did: &str,
        initiator_canonical_did: &str,
        responder_canonical_did: &str,
        initiator_xpub_hex: &str,
        responder_xpub_hex: &str,
        initiator_nonce: &str,
        responder_nonce: &str,
    ) -> ([u8; 32], [u8; 16]) {
        let peer_pub = x25519_dalek::PublicKey::from(peer_pub_bytes);
        let shared = my_secret.diffie_hellman(&peer_pub);
        let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());

        let info_tail = [
            b"|",
            initiator_did.as_bytes(),
            b"|",
            responder_did.as_bytes(),
            b"|",
            initiator_canonical_did.as_bytes(),
            b"|",
            responder_canonical_did.as_bytes(),
            b"|",
            initiator_xpub_hex.as_bytes(),
            b"|",
            responder_xpub_hex.as_bytes(),
            b"|",
            initiator_nonce.as_bytes(),
            b"|",
            responder_nonce.as_bytes(),
        ]
        .concat();

        let mut aes_key = [0u8; 32];
        let mut aes_info = b"buckyos-rtcp-v4 aes256-key".to_vec();
        aes_info.extend_from_slice(&info_tail);
        hk.expand(&aes_info, &mut aes_key)
            .expect("HKDF expand for aes256-key must succeed for 32-byte output");

        let mut iv = [0u8; 16];
        let mut iv_info = b"buckyos-rtcp-v4 iv-salt".to_vec();
        iv_info.extend_from_slice(&info_tail);
        hk.expand(&iv_info, &mut iv)
            .expect("HKDF expand for iv-salt must succeed for 16-byte output");

        (aes_key, iv)
    }

    async fn admit_handshake_source(&self, ip: std::net::IpAddr) -> bool {
        const MAX_TRACKED_HANDSHAKE_IPS: usize = 4096;
        let now = Instant::now();
        let mut rates = self.handshake_rates.lock().await;
        if !rates.contains_key(&ip) && rates.len() >= MAX_TRACKED_HANDSHAKE_IPS {
            if let Some(oldest) = rates
                .iter()
                .min_by_key(|(_, state)| state.last_refill)
                .map(|(ip, _)| *ip)
            {
                rates.remove(&oldest);
            }
        }
        let state = rates.entry(ip).or_insert_with(|| HandshakeRateState {
            tokens: f64::from(self.security.limits.handshake_request_burst),
            last_refill: now,
        });
        let elapsed = now.duration_since(state.last_refill).as_secs_f64();
        state.tokens = (state.tokens
            + elapsed * f64::from(self.security.limits.handshake_requests_per_second))
        .min(f64::from(self.security.limits.handshake_request_burst));
        state.last_refill = now;
        if state.tokens < 1.0 {
            return false;
        }
        state.tokens -= 1.0;
        true
    }

    pub async fn start(self: &Arc<Self>) -> TunnelResult<JoinHandle<()>> {
        let addr: SocketAddr = self.bind_addr.parse().map_err(|e| {
            let msg = format!("invalid bind address {}: {}", self.bind_addr, e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;
        let sockaddr: socket2::SockAddr = addr.into();
        let domain = match addr {
            std::net::SocketAddr::V4(_) => socket2::Domain::IPV4,
            std::net::SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(|e| {
                    let msg = format!("create socket error:{}", e);
                    error!("{}", msg);
                    TunnelError::BindError(msg)
                })?;
        crate::stack::try_enable_dual_stack(&socket, addr);
        socket.set_nonblocking(true).map_err(|e| {
            let msg = format!("set nonblocking error:{}", e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;
        crate::stack::set_tcp_reuse_address(&socket, self.reuse_address).map_err(|e| {
            let msg = format!("set reuse address error:{}", e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;
        socket.bind(&sockaddr).map_err(|e| {
            let msg = format!("bind rtcp listener error:{}", e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;
        socket.listen(1024).map_err(|e| {
            let msg = format!("listen rtcp listener error:{}", e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;
        #[cfg(unix)]
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(socket.into_raw_fd()) };
        #[cfg(windows)]
        let std_listener =
            unsafe { std::net::TcpListener::from_raw_socket(socket.into_raw_socket()) };
        let rtcp_listener = TcpListener::from_std(std_listener).map_err(|e| {
            let msg = format!("bind rtcp listener error:{}", e);
            error!("{}", msg);
            TunnelError::BindError(msg)
        })?;

        info!(
            "RTcp stack {} start ok: {}",
            self.this_device_did.to_string(),
            self.bind_addr
        );

        let this = self.clone();
        let handle = task::spawn(async move {
            loop {
                let (stream, addr) = match rtcp_listener.accept().await {
                    Ok(value) => value,
                    Err(e) => {
                        error!("RTcp listener accept failed: {}", e);
                        continue;
                    }
                };
                debug!("RTcp stack accept new tcp stream from {}", addr.clone());

                let Some(initial_permit) = this.try_acquire_initial_handshake_permit(addr) else {
                    continue;
                };
                if let Err(e) = Self::configure_tcp_keepalive(&stream) {
                    debug!("cannot configure TCP keepalive for {}: {}", addr, e);
                }
                crate::enable_tcp_nodelay(&stream);
                let this = this.clone();
                let task_owner = this.clone();
                this.spawn_runtime_task(async move {
                    task_owner
                        .serve_connection_with_permit(stream, addr, initial_permit)
                        .await;
                });
            }
        });

        Ok(handle)
    }

    pub async fn serve_connection(self: &Arc<Self>, stream: TcpStream, addr: SocketAddr) {
        let Some(initial_permit) = self.try_acquire_initial_handshake_permit(addr) else {
            return;
        };
        self.serve_connection_with_permit(stream, addr, initial_permit)
            .await;
    }

    fn try_acquire_initial_handshake_permit(
        &self,
        addr: SocketAddr,
    ) -> Option<OwnedSemaphorePermit> {
        match self.pending_handshakes.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                warn!(
                    "reject RTcp connection from {}: pending initial-handshake quota exhausted",
                    addr
                );
                None
            }
        }
    }

    async fn serve_connection_with_permit(
        self: &Arc<Self>,
        stream: TcpStream,
        addr: SocketAddr,
        initial_permit: OwnedSemaphorePermit,
    ) {
        if !self.tunnel_map.is_running().await {
            debug!(
                "reject RTCP connection from {} after shutdown started",
                addr
            );
            return;
        }
        let deadline = Duration::from_secs(self.security.limits.handshake_timeout_secs);
        let established = match timeout(
            deadline,
            self.establish_connection(stream, addr, initial_permit),
        )
        .await
        {
            Ok(established) => established,
            Err(_) => {
                warn!(
                    "reject RTcp connection from {}: handshake deadline {:?} exceeded",
                    addr, deadline
                );
                return;
            }
        };

        let Some(established) = established else {
            return;
        };

        self.run_established_inbound(established).await;
    }

    async fn establish_connection(
        self: &Arc<Self>,
        mut stream: TcpStream,
        addr: SocketAddr,
        initial_permit: OwnedSemaphorePermit,
    ) -> Option<EstablishedInboundTunnel> {
        let source_info = addr.to_string();
        let first_package =
            RTcpTunnelPackage::read_package(Pin::new(&mut stream), true, source_info.as_str())
                .await;
        if first_package.is_err() {
            error!(
                "Read first package error: {}, {}",
                addr,
                first_package.err().unwrap()
            );
            return None;
        }

        debug!(
            "RTcp stream {} read first package ok",
            self.this_device_did.to_string()
        );
        let package = first_package.unwrap();
        match package {
            RTcpTunnelPackage::HelloStream(session_key) => {
                debug!(
                    "RTcp stack {} accept new stream: {}, {}",
                    self.this_device_did.to_string(),
                    addr,
                    session_key
                );
                // HelloStream only needs the shared quota while its first
                // packet is unclassified. A valid stream must not consume a
                // tunnel-handshake slot while it is delivered to its waiter.
                drop(initial_permit);
                self.on_new_stream(stream, session_key).await;
                None
            }
            RTcpTunnelPackage::Hello(hello_package) => {
                if !self.admit_handshake_source(addr.ip()).await {
                    warn!(
                        "reject RTcp tunnel handshake from {}: per-IP rate exceeded",
                        addr
                    );
                    return None;
                }
                debug!(
                    "RTcp stack {} accept new tunnel: {}, {} -> {}",
                    self.this_device_did.to_string(),
                    addr,
                    hello_package.body.from_id,
                    hello_package.body.to_id
                );

                // The initial-read permit becomes the tunnel-handshake permit
                // and remains scoped to this future. It is released as soon
                // as establishment returns, before the accepted tunnel enters
                // its long-running control read loop.
                let _handshake_permit = initial_permit;
                self.on_new_tunnel(stream, hello_package).await
            }
            _ => {
                error!("Unsupported first package type for rtcp stack: {}", addr);
                None
            }
        }
    }

    async fn run_established_inbound(self: &Arc<Self>, established: EstablishedInboundTunnel) {
        let EstablishedInboundTunnel {
            tunnel,
            tunnel_key,
            source_device_id,
            source_addr,
            registration,
            authority_confirmation,
        } = established;

        let accepted = registration.accepted;
        registration.mark_tunnels_closed();
        let cleanup_registered =
            self.spawn_cleanup_task("finishing authenticated inbound registration", async move {
                RTcpTunnelMap::finish_authenticated_registration(registration).await;
            });
        debug_assert!(
            cleanup_registered,
            "inbound cleanup must be registered before cleanup drain starts"
        );

        if !accepted {
            warn!(
                "reject rtcp tunnel from {} {} after verified-cache arbitration",
                source_device_id, source_addr
            );
            return;
        }

        info!(
            "Tunnel {} accept from {} OK, instance {}, start running",
            source_device_id.as_str(),
            tunnel_key.as_str(),
            tunnel.instance_id()
        );

        if let Some((logical_did, candidate_jwt, source_ip, document_revision)) =
            authority_confirmation
        {
            let this = self.clone();
            self.spawn_runtime_task(async move {
                this.maybe_spawn_authority_confirmation(
                    logical_did,
                    candidate_jwt,
                    source_ip,
                    document_revision,
                )
                .await;
            });
        }

        tunnel.run().await;

        info!(
            "Tunnel {} instance {} end",
            tunnel_key.as_str(),
            tunnel.instance_id()
        );

        self.tunnel_map
            .remove_if_current(&tunnel_key, &tunnel)
            .await;
    }

    async fn on_new_stream(&self, stream: TcpStream, session_key: String) {
        // find waiting ropen stream by session_key
        let real_key = format!(
            "{}_{}",
            self.this_device_did.to_string(),
            session_key.as_str()
        );

        self.stream_helper
            .notify_ropen_stream(stream, real_key.as_str())
            .await;
    }

    async fn on_new_tunnel(
        self: &Arc<Self>,
        stream: TcpStream,
        hello_package: RTcpHelloPackage,
    ) -> Option<EstablishedInboundTunnel> {
        let source_addr = match stream.peer_addr() {
            Ok(addr) => Some(addr),
            Err(e) => {
                warn!("get tunnel peer addr before validation failed: {}", e);
                None
            }
        };
        let source_addr_log = source_addr
            .map(|addr| addr.to_string())
            .unwrap_or_else(|| "<unknown>".to_string());

        let Some(token) = hello_package.body.tunnel_token.as_ref() else {
            warn!(
                "reject rtcp tunnel from {}: hello.body.tunnel_token is none",
                source_addr_log
            );
            return None;
        };

        // I1 steps ①–②: parse the signed claims without verification only to
        // reject obvious binding mismatches. No resolver or network access is
        // allowed before possession proof.
        let unverified_claims = match decode_jwt_claim_without_verify(token).and_then(|value| {
            serde_json::from_value::<TunnelTokenPayload>(value)
                .map_err(|e| NSError::DecodeJWTError(e.to_string()))
        }) {
            Ok(claims) => claims,
            Err(e) => {
                warn!(
                    "reject rtcp tunnel from {}: parse tunnel_token claims failed: {}",
                    source_addr_log, e
                );
                return None;
            }
        };
        if let Err(err) =
            Self::validate_hello_signed_bindings(&unverified_claims, &hello_package.body)
        {
            warn!("reject rtcp tunnel from {}: {}", source_addr_log, err);
            return None;
        }
        let claimed_from = unverified_claims.from.clone();

        // I1 step ③: parse the candidate document/key and perform same-zone
        // string prefiltering. This is rejection-only; trust is established
        // later by name-client.
        let (claimed_source_did, candidate_key, candidate_document) =
            match self.parse_source_candidate(&hello_package.body) {
                Ok(candidate) => candidate,
                Err(e) => {
                    warn!(
                        "reject rtcp tunnel from {}: candidate identity invalid: {}",
                        source_addr_log, e
                    );
                    return None;
                }
            };
        if canonical_dev_did_from_ed25519_pk(&candidate_key) == self.this_device_dev_did {
            debug!(
                "reject rtcp tunnel from {}: candidate key belongs to this device ({})",
                source_addr_log,
                self.this_device_dev_did.to_string()
            );
            return None;
        }
        let candidate_public_key = DecodingKey::from_ed_der(&candidate_key);

        // I1 step ④: prove possession before any LocalAndZone resolution.
        let (initiator_xpub_bytes, hello_payload) = match RTcpInner::verify_hello_token(
            token,
            &candidate_public_key,
            Some(claimed_from.as_str()),
        ) {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "reject rtcp tunnel from {}: verify hello possession token error:{}",
                    source_addr_log, e
                );
                return None;
            }
        };

        // v4 anti-replay: every Hello token must bind this responder
        // and must not be replayed within its exp window.
        let this_host = self.this_device_did.to_raw_host_name();
        if let Err(e) = Self::validate_hello_target(
            &hello_payload.to,
            &hello_payload.canonical_to,
            &hello_package.body.to_id,
            &this_host,
            &self.this_device_dev_did,
        ) {
            warn!(
                "reject rtcp tunnel from {}: token.to {} not accepted for this device {}: {}",
                source_addr_log, hello_payload.to, this_host, e
            );
            return None;
        }

        // A previously denied logical identity cannot re-enter through a
        // LocalAndZone snapshot. The only recovery path is an exact fresh
        // Current document from RemoteAuthority, and it completes before the
        // application listener can observe the candidate.
        if claimed_source_did.method != "dev" {
            let Some(candidate_jwt) = hello_package.body.device_doc_jwt.as_deref() else {
                warn!(
                    "reject rtcp tunnel from {}: logical identity has no recovery candidate",
                    source_addr_log
                );
                return None;
            };
            if let Err(err) = self
                .recover_negative_authority_candidate(&claimed_source_did, candidate_jwt)
                .await
            {
                warn!(
                    "reject rtcp tunnel from {} {} before LocalAndZone/listener: {}",
                    claimed_source_did.to_string(),
                    source_addr_log,
                    err
                );
                return None;
            }
        }

        // I1 step ⑤: now and only now may LocalAndZone assemble the trusted
        // snapshot and verify the owner-backed document.
        let source_device = match self
            .resolve_source_device_info(
                &hello_package.body,
                &claimed_source_did,
                candidate_key,
                candidate_document.as_ref(),
            )
            .await
        {
            Ok(source_device) => source_device,
            Err(e) => {
                warn!(
                    "reject rtcp tunnel from {}: verify source device info error:{}",
                    source_addr_log, e
                );
                return None;
            }
        };
        let source_device_id = source_device.source_device_id;
        let source_device_info = source_device.source_device_info;
        let source_dev_did = source_device.canonical_dev_did;
        let identity_trust = source_device.identity_trust;
        let zone_relation = source_device.zone_relation;
        let verified_cache_entry = source_device.verified_cache_entry;
        let authority_candidate_revision = verified_cache_entry
            .as_ref()
            .map(|entry| entry.identity.document_revision.clone());

        // One-to-one binding pre-check before HelloAck, listener authorization
        // and publication: a named identity whose canonical DEV DID is bound
        // to a different verified logical name cannot be admitted. This early
        // read is rejection-only; the authoritative arbitration re-runs inside
        // the map/verified-cache commit sequence.
        if let Some(entry) = verified_cache_entry.as_ref() {
            if let Some(bound_logical) = self
                .tunnel_map
                .find_conflicting_binding(
                    &entry.identity.logical_did,
                    &entry.identity.canonical_dev_did,
                )
                .await
            {
                warn!(
                    "reject rtcp tunnel from {} {}: canonical device {} is already bound to \
                     verified logical name {}",
                    source_device_id,
                    source_addr_log,
                    entry.identity.canonical_dev_did,
                    bound_logical
                );
                return None;
            }
        }

        let source_did = match DID::from_str(source_device_id.as_str()) {
            Ok(did) => did,
            Err(e) => {
                warn!(
                    "reject rtcp tunnel from {} {}: parser remote did error:{}",
                    source_device_id, source_addr_log, e
                );
                return None;
            }
        };
        let now_ts = buckyos_get_unix_timestamp();
        // Retain the nonce for the FULL signature-acceptance window, not
        // just until `exp`. jsonwebtoken accepts a token up to
        // `exp + JWT_LEEWAY_SECS`, so if we only kept the nonce until
        // `exp`, a replay captured within that leeway would pass
        // signature validation *and* find a freshly-evicted slot --
        // defeating the anti-replay guarantee. See regression test
        // nonce_cache_retains_entry_past_exp_within_leeway.
        let retain_until = hello_payload.exp.saturating_add(JWT_LEEWAY_SECS);
        let source_dev_device_id = source_dev_did.to_string();
        let fresh = self
            .nonce_cache
            .insert_if_fresh(
                source_dev_device_id.as_str(),
                &hello_payload.nonce,
                retain_until,
                now_ts,
            )
            .await;
        if !fresh {
            warn!(
                "reject rtcp tunnel from {} {}: replayed Hello nonce",
                source_device_id, source_addr_log
            );
            return None;
        }

        let source_addr = match source_addr {
            Some(addr) => addr,
            None => {
                warn!(
                    "reject rtcp tunnel from {}: peer addr unavailable",
                    source_device_id
                );
                return None;
            }
        };

        let remote_stack = RTcpTargetStackEP::new(source_did, hello_package.body.my_port);
        if remote_stack.is_err() {
            error!("parser remote did error:{}", remote_stack.err().unwrap());
            return None;
        }
        let remote_stack = remote_stack.unwrap();

        // v4: generate a fresh ephemeral X25519 keypair, sign an
        // ack JWT binding it to the initiator's xpub, ship HelloAck in
        // the clear, then derive (aes_key, iv) from ECDH(my_eph,
        // peer_eph) via HKDF and wrap the stream. Only after the AEAD-
        // protected HelloAckConfirm is verified do we admit the tunnel.
        //
        // hello_payload.from is the JWT-verified raw hostname. Echo the
        // signed raw hostnames in HelloAck and use the same bytes in HKDF,
        // independently of either peer's web3 bridge config.
        let initiator_hostname = hello_payload.from.clone();
        let ack_state = match self
            .generate_ack_token(
                initiator_hostname.as_str(),
                &hello_payload.xpub,
                &hello_payload.to,
            )
            .await
        {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    "reject rtcp tunnel from {} {}: generate ack token error:{}",
                    source_device_id, source_addr, e
                );
                return None;
            }
        };
        let (ack_token, my_secret, my_xpub_bytes, my_nonce_hex) = ack_state;
        let my_xpub_hex: String = my_xpub_bytes.encode_hex();

        let mut challenge_bytes = [0u8; 16];
        rand::rng().fill(&mut challenge_bytes);
        let challenge_hex: String = challenge_bytes.encode_hex();

        let mut bearing: RTcpBearingStream = Box::new(stream);
        let ack_pkg = RTcpHelloAckPackage::new(
            0,
            ack_token,
            challenge_hex.clone(),
            hello_payload.to.clone(),
        );
        let handshake_seq = ack_pkg.seq;
        if let Err(e) = timeout(
            HELLO_HANDSHAKE_TIMEOUT,
            RTcpTunnelPackage::send_package(Pin::new(&mut bearing), ack_pkg),
        )
        .await
        .map_err(|_| TunnelError::ReasonError("HelloAck send timed out".to_string()))
        .and_then(|r| {
            r.map_err(|e| TunnelError::ReasonError(format!("HelloAck send error: {}", e)))
        }) {
            warn!(
                "reject rtcp tunnel from {} {}: {}",
                source_device_id, source_addr, e
            );
            return None;
        }

        let (aes_key, iv) = RTcpInner::derive_session_secrets(
            my_secret,
            initiator_xpub_bytes,
            &initiator_hostname,
            &hello_payload.to,
            &source_dev_did.to_string(),
            &self.this_device_dev_did.to_string(),
            &hello_payload.xpub,
            &my_xpub_hex,
            &hello_payload.nonce,
            &my_nonce_hex,
        );
        let mut encrypted_stream =
            EncryptedStream::new_control(bearing, &aes_key, &iv, EncryptionRole::Responder);

        if let Err(e) = responder_key_confirmation(&mut encrypted_stream, &challenge_hex).await {
            warn!(
                "reject rtcp tunnel from {} {}: key confirmation failed: {}",
                source_device_id, source_addr, e
            );
            return None;
        }

        let endpoint = TunnelEndpoint {
            device_id: source_device_id.clone(),
            port: hello_package.body.my_port,
            canonical_device_id: Some(source_dev_did.to_string()),
            identity_trust: Some(identity_trust.to_string()),
            zone_relation: Some(zone_relation_label(zone_relation).to_string()),
        };
        if let Err(e) = self
            .listener
            .on_new_tunnel(endpoint.clone(), source_addr, source_device_info)
            .await
        {
            let reason = format!("listener rejected tunnel: {}", e);
            warn!(
                "reject rtcp tunnel from {} {}: {}",
                endpoint.device_id, source_addr, e
            );
            if let Err(send_err) =
                responder_send_tunnel_result(&mut encrypted_stream, handshake_seq, false, reason)
                    .await
            {
                debug!(
                    "send listener rejection to {} {} failed: {}",
                    endpoint.device_id, source_addr, send_err
                );
            }
            return None;
        }

        let tunnel = RTcpTunnel::new(
            self.stream_helper.clone(),
            self.this_device_did.clone(),
            &remote_stack,
            RtcpAddressResolutionContext::without_device_info(
                remote_stack.did.clone(),
                ResolveIpTargetKind::Device,
                zone_relation,
            ),
            false,
            encrypted_stream,
            Some(source_addr),
            None,
            aes_key,
            &self.security,
            self.listener.clone(),
            self.runtime_tasks.read().unwrap().clone(),
        );
        tunnel.set_identity(&source_dev_did, identity_trust);
        let tunnel_key = self.format_tunnel_key(&source_dev_did, None);

        // The document is accepted only after the peer has proved possession
        // of its device key, completed key confirmation, and passed the
        // application listener's authorization.  Commit it now as RTCP's
        // high-water/CAS step.  A concurrent newer or conflicting acceptance
        // wins in name-client's DocRevision merge.  RTcpTunnelMap holds
        // a dedicated commit guard across this cache CAS and the subsequent
        // map/index publication, closing the gap where an old successful CAS
        // could otherwise resume after a newer tunnel's index scan.
        let registration = match self
            .tunnel_map
            .register_authenticated_inbound(&tunnel_key, tunnel.clone(), verified_cache_entry)
            .await
        {
            Ok(registration) => registration,
            Err(err) => {
                let reason = format!("cannot commit accepted device document: {}", err);
                warn!(
                    "reject rtcp tunnel from {} {}: cannot commit accepted device document: {}",
                    source_device_id, source_addr, err
                );
                if let Err(send_err) = tunnel
                    .send_tunnel_result(handshake_seq, false, reason)
                    .await
                {
                    debug!(
                        "send cache-arbitration rejection to {} {} failed: {}",
                        source_device_id, source_addr, send_err
                    );
                }
                tunnel.mark_closed();
                return None;
            }
        };

        let accepted = registration.accepted;
        let result_reason = registration.rejection_reason.clone().unwrap_or_default();
        let publication_guard = PublishedInboundGuard::new(
            self.tunnel_map.clone(),
            self.cleanup_tasks.clone(),
            tunnel_key.clone(),
            tunnel.clone(),
            registration,
        );
        if let Err(err) = tunnel
            .send_tunnel_result(handshake_seq, accepted, result_reason)
            .await
        {
            warn!(
                "finalize rtcp tunnel from {} {} failed: {}",
                source_device_id, source_addr, err
            );
            return None;
        }
        if !accepted {
            warn!(
                "reject duplicate rtcp tunnel from {} {} after map arbitration",
                source_device_id, source_addr
            );
            return None;
        }
        let registration = publication_guard.disarm();

        let authority_confirmation = if matches!(
            identity_trust,
            RtcpIdentityTrust::TrustedHostSnapshot | RtcpIdentityTrust::TrustedZoneSnapshot
        ) && claimed_source_did.method != "dev"
        {
            hello_package
                .body
                .device_doc_jwt
                .clone()
                .and_then(|candidate_jwt| {
                    authority_candidate_revision.map(|document_revision| {
                        (
                            claimed_source_did,
                            candidate_jwt,
                            source_addr.ip(),
                            document_revision,
                        )
                    })
                })
        } else {
            None
        };

        // TunnelResult is the last await after publication. The publication
        // guard removes the candidate if that send is cancelled or fails; once
        // it succeeds, disarming and returning happen in the same future poll.
        Some(EstablishedInboundTunnel {
            tunnel,
            tunnel_key,
            source_device_id,
            source_addr,
            registration,
            authority_confirmation,
        })
    }

    async fn maybe_spawn_authority_confirmation(
        self: &Arc<Self>,
        logical_did: DID,
        candidate_jwt: String,
        source_ip: std::net::IpAddr,
        document_revision: DocRevision,
    ) {
        let now = buckyos_get_unix_timestamp();
        let max_age = match self
            .security
            .inbound_admission
            .authority_reconfirm_max_age
            .as_secs()
        {
            Ok(value) => value,
            Err(err) => {
                error!(
                    "skip RTCP authority confirmation for {}: invalid max age: {}",
                    logical_did.to_string(),
                    err
                );
                return;
            }
        };
        let identity_key = logical_did.to_string();
        let Some(ticket) = self
            .tunnel_map
            .begin_authority_confirmation(&identity_key, &document_revision, now, max_age)
            .await
        else {
            return;
        };

        let this = self.clone();
        self.spawn_runtime_task(async move {
            let permit = match this
                .authority_confirmation_slots
                .clone()
                .acquire_owned()
                .await
            {
                Ok(permit) => permit,
                Err(_) => {
                    this.tunnel_map
                        .complete_authority_unavailable_if_current(
                            &identity_key,
                            &ticket,
                            buckyos_get_unix_timestamp(),
                        )
                        .await;
                    return;
                }
            };
            let _permit = permit;
            let opts = this.authority_current_opts();
            let budget = Duration::from_secs(this.security.limits.handshake_timeout_secs.max(1));
            let confirmation = verify_document(
                &logical_did,
                Some(DidDocType::Device),
                &EncodedDocument::Jwt(candidate_jwt.clone()),
                Revision::current(),
                opts.clone(),
            )
            .await;

            let completed_at = buckyos_get_unix_timestamp();
            match confirmation {
                Ok(report) => {
                    let (authority_latest, authority_negative, authority_answered) =
                        RTcpInner::authority_receipt_summary(&opts, &logical_did);
                    let current_matches_ticket =
                        authority_latest.as_ref() == Some(&ticket.document_revision);
                    if report.success(&Revision::current())
                        && current_matches_ticket
                        && report.revision.as_ref() == Some(&ticket.document_revision)
                    {
                        let upgraded = this
                            .tunnel_map
                            .complete_authority_confirmed_if_current(
                                &identity_key,
                                &ticket,
                                completed_at,
                            )
                            .await;
                        info!(
                            "RTCP authority confirmation passed for {} from {}; upgraded {} tunnel(s)",
                            identity_key, source_ip, upgraded
                        );
                    } else if authority_negative
                        || report.is_revoked
                        || report.is_disabled
                        || (authority_latest.is_some() && !current_matches_ticket)
                    {
                        let reason = if let Some(latest) = authority_latest.as_ref() {
                            if !current_matches_ticket {
                                format!(
                                    "authority Current revision {:?} differs from admitted revision {:?}",
                                    latest, ticket.document_revision
                                )
                            } else {
                                format!("AuthorityNotCurrent: {}", report.reason())
                            }
                        } else {
                            format!("AuthorityNotCurrent: {}", report.reason())
                        };
                        warn!(
                            "RTCP authority confirmation rejected {} from {}: {}",
                            identity_key, source_ip, reason
                        );
                        this.tunnel_map
                            .complete_authority_negative_if_current(
                                &identity_key,
                                &ticket,
                                completed_at,
                                &reason,
                            )
                            .await;
                    } else if RTcpInner::is_definite_verify_rejection(&report) {
                        warn!(
                            "RTCP authority confirmation definitively rejected {} from {}: {}",
                            identity_key,
                            source_ip,
                            report.reason()
                        );
                        let reason = format!("definite authority rejection: {}", report.reason());
                        this.tunnel_map
                            .complete_authority_negative_if_current(
                                &identity_key,
                                &ticket,
                                completed_at,
                                &reason,
                            )
                            .await;
                    } else {
                        if authority_answered {
                            info!(
                                "RTCP authority confirmation did not establish a current published device document for {} from {}; retaining snapshot trust: {}",
                                identity_key,
                                source_ip,
                                report.reason()
                            );
                        } else {
                            warn!(
                                "RTCP authority confirmation unavailable for {} from {}: {}",
                                identity_key,
                                source_ip,
                                report.reason()
                            );
                        }
                        this.tunnel_map
                            .complete_authority_unavailable_if_current(
                                &identity_key,
                                &ticket,
                                completed_at,
                            )
                            .await;
                    }
                }
                Err(err) => {
                    warn!(
                        "RTCP authority confirmation for {} from {} did not complete within {:?}: {}",
                        identity_key, source_ip, budget, err
                    );
                    this.tunnel_map
                        .complete_authority_unavailable_if_current(
                            &identity_key,
                            &ticket,
                            completed_at,
                        )
                        .await;
                }
            }
        });
    }

    // Fast path of create_tunnel: the target was resolved recently and the
    // device it resolved to still has a live tunnel, so hand that tunnel out
    // without waiting for the authority again. The name is revalidated off the
    // stream path once the resolution is older than PEER_IDENTITY_FRESH_FOR;
    // if that finds the name re-bound, the next call no longer lands here.
    //
    // Anything other than a live tunnel (none, a binding conflict, an
    // authority Negative, shutdown) is left to the resolving path, which
    // reports it the way it always has.
    async fn reuse_tunnel_by_recent_identity(
        self: &Arc<Self>,
        remote_stack: &RTcpTargetStackEP,
    ) -> Option<RTcpTunnel> {
        let cache_key = remote_stack.did.to_string();
        let cached = self.peer_identities.get(&cache_key)?;
        let tunnel_key = self.format_tunnel_key(
            &cached.value.canonical_dev_did,
            remote_stack.bootstrap_stream_url.as_deref(),
        );
        let name_binding = cached.value.logical_name_binding();
        let tunnel = self
            .tunnel_map
            .acquire_outbound(tunnel_key.as_str(), name_binding.as_ref())
            .await
            .ok()
            .flatten()?;
        if cached.stale && self.peer_identities.begin_refresh(&cache_key) {
            self.spawn_peer_identity_refresh(remote_stack.did.clone(), cache_key);
        }
        debug!(
            "Reuse tunnel {} by the recent resolution of {}",
            tunnel_key.as_str(),
            remote_stack.did.to_string()
        );
        tunnel.mark_use();
        Some(tunnel)
    }

    fn spawn_peer_identity_refresh(self: &Arc<Self>, remote_did: DID, cache_key: String) {
        let this = self.clone();
        let task_key = cache_key.clone();
        let spawned = self.spawn_runtime_task(async move {
            match this.resolve_remote_tunnel_identity(&remote_did).await {
                Ok(identity) => this.peer_identities.store(task_key, identity),
                Err(e) => {
                    // Stop vouching for a name the authority did not confirm
                    // this time: the next call resolves before it reuses.
                    warn!(
                        "revalidating RTCP peer {} failed, its tunnel is no longer reused without resolving: {}",
                        task_key, e
                    );
                    this.peer_identities.remove(&task_key);
                }
            }
        });
        if !spawned {
            self.peer_identities.remove(&cache_key);
        }
    }

    pub async fn create_tunnel(
        self: &Arc<Self>,
        tunnel_stack_id: Option<&str>,
    ) -> TunnelResult<Box<dyn TunnelBox>> {
        self.tunnel_map.ensure_running().await?;
        // lookup existing tunnel and resue it
        if tunnel_stack_id.is_none() {
            return Err(TunnelError::ReasonError(
                "rtcp remote stack id is none".to_string(),
            ));
        }
        let tunnel_stack_id = tunnel_stack_id.unwrap();
        let mut remote_stack = parse_rtcp_stack_id_checked(tunnel_stack_id).map_err(|e| {
            TunnelError::ConnectError(format!(
                "invalid remote stack id '{}': {}",
                tunnel_stack_id, e
            ))
        })?;
        let target_device_id = remote_stack.did.to_string();
        if let Some(tunnel) = self.reuse_tunnel_by_recent_identity(&remote_stack).await {
            return Ok(Box::new(tunnel));
        }
        // Resolve once and carry the exact identity snapshot through the
        // tunnel key and every connection attempt. Re-resolving while
        // constructing Hello could otherwise register a handshake completed
        // with a newly-rotated key under a key derived from the old one.
        let responder_identity = match self
            .resolve_remote_tunnel_identity(&remote_stack.did)
            .await
        {
            Ok(identity) => identity,
            Err(e) => {
                self.peer_identities.remove(&target_device_id);
                return Err(e);
            }
        };
        // A did:dev target is its own key: resolving it costs nothing, so
        // there is nothing to remember.
        if responder_identity.trust != RtcpIdentityTrust::KeyDid {
            self.peer_identities
                .store(target_device_id.clone(), responder_identity.clone());
        }
        if !remote_stack.explicit_port {
            if let Some(port) = responder_identity.rtcp_port {
                remote_stack.stack_port = port;
            }
        }
        let remote_dev_did = responder_identity.canonical_dev_did.clone();
        let remote_device_id = remote_dev_did.to_string();
        let tunnel_key = self.format_tunnel_key(
            &remote_dev_did,
            remote_stack.bootstrap_stream_url.as_deref(),
        );
        let name_binding = responder_identity.logical_name_binding();
        debug!(
            "will create tunnel to {} (canonical {}), tunnel key is {}, try reuse",
            target_device_id.as_str(),
            remote_device_id.as_str(),
            tunnel_key.as_str()
        );

        // Reuse an existing tunnel only after the one-to-one arbitration: a
        // named target whose canonical DEV DID is bound to a different
        // verified logical name is rejected instead of silently sharing the
        // earlier tunnel. Direct did:dev addressing carries no name binding
        // and keeps sharing the device tunnel by design.
        match self
            .tunnel_map
            .acquire_outbound(tunnel_key.as_str(), name_binding.as_ref())
            .await
        {
            Ok(Some(tunnel)) => {
                debug!("Reuse tunnel {}", tunnel_key.as_str());
                tunnel.mark_use();
                return Ok(Box::new(tunnel));
            }
            Ok(None) => {}
            Err(OutboundAcquireError::Stopped) => {
                return Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()));
            }
            Err(conflict) => {
                let msg = format!(
                    "rtcp target {} rejected by one-to-one name binding: {}",
                    target_device_id, conflict
                );
                warn!("{}", msg);
                return Err(TunnelError::DocumentError(msg));
            }
        }

        // Only one creator per canonical tunnel key may proceed into bootstrap
        // or Happy-Eyeballs connection establishment. Concurrent callers wait
        // here, then reuse the winner published by the active creator.
        let _create_permit = self.create_flights.acquire(tunnel_key.clone()).await;
        match self
            .tunnel_map
            .acquire_outbound(tunnel_key.as_str(), name_binding.as_ref())
            .await
        {
            Ok(Some(tunnel)) => {
                debug!(
                    "Reuse tunnel {} after waiting for concurrent creator",
                    tunnel_key.as_str()
                );
                tunnel.mark_use();
                return Ok(Box::new(tunnel));
            }
            Ok(None) => {}
            Err(OutboundAcquireError::Stopped) => {
                return Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()));
            }
            Err(conflict) => {
                let msg = format!(
                    "rtcp target {} rejected by one-to-one name binding: {}",
                    target_device_id, conflict
                );
                warn!("{}", msg);
                return Err(TunnelError::DocumentError(msg));
            }
        }

        // `params@remote` bootstrap: build the tunnel's bearing stream through
        // the tunnel framework instead of opening a direct TCP connection.
        if let Some(bootstrap_url) = remote_stack.bootstrap_stream_url.as_ref() {
            let tunnel_manager = self.tunnel_manager.clone().ok_or_else(|| {
                TunnelError::ReasonError(
                    "rtcp bootstrap URL present but tunnel_manager is not set".to_string(),
                )
            })?;
            let mut bootstrap_url_parsed = Url::parse(bootstrap_url).map_err(|e| {
                TunnelError::ReasonError(format!(
                    "invalid bootstrap stream url '{}': {}",
                    bootstrap_url, e
                ))
            })?;
            // `rtcp://<relay>/` without a stream target relays to this
            // tunnel's own remote at its effective RTCP port.
            if bootstrap_url_parsed.scheme() == "rtcp"
                && bootstrap_url_parsed
                    .path()
                    .trim_start_matches('/')
                    .is_empty()
            {
                bootstrap_url_parsed.set_path(&format!(
                    "/{}:{}",
                    remote_stack.did.to_host_name(),
                    remote_stack.stack_port
                ));
            }

            let bearing = tunnel_manager
                .open_stream_by_url(&bootstrap_url_parsed)
                .await
                .map_err(|e| {
                    if matches!(e, TunnelError::SelfTunnel(_)) {
                        return e;
                    }
                    let msg = format!(
                        "open bootstrap stream '{}' for {} failed: {}",
                        bootstrap_url, target_device_id, e
                    );
                    error!("{}", msg);
                    TunnelError::ConnectError(msg)
                })?;

            let state = self
                .generate_tunnel_token_for_identity(responder_identity.clone())
                .map_err(|e| {
                    let msg = format!("generate tunnel token error: {}, {}", remote_device_id, e);
                    error!("{}", msg);
                    e
                })?;
            let responder_trust = state.responder_trust;
            let responder_canonical_did =
                DID::from_str(&state.responder_canonical_did).map_err(|e| {
                    TunnelError::DocumentError(format!("invalid canonical responder DID: {}", e))
                })?;
            let initiator_did = self.this_device_did.to_raw_host_name();

            let addr: SocketAddr = self.bind_addr.parse().unwrap();
            let hello_package = RTcpHelloPackage::new(
                0,
                self.this_device_did.to_string(),
                target_device_id.clone(),
                addr.port(),
                Some(state.token.clone()),
                self.this_device_doc_jwt.clone(),
            );

            let mut bearing: RTcpBearingStream = bearing;
            RTcpTunnelPackage::send_package(Pin::new(&mut bearing), hello_package)
                .await
                .map_err(|e| {
                    let msg = format!(
                        "send hello over bootstrap stream '{}' for {} failed: {}",
                        bootstrap_url, remote_device_id, e
                    );
                    error!("{}", msg);
                    TunnelError::ConnectError(msg)
                })?;

            // v4 key confirmation: read plaintext HelloAck off the
            // bearing, verify the responder's signed ack_token, derive
            // session keys, wrap, and ship the AEAD-protected confirm
            // before the tunnel is registered. A responder that didn't
            // actually derive the same AES key (or a MitM splicing in a
            // stale ack) is dropped here before any user traffic flows.
            let (encrypted_stream, aes_key) =
                initiator_complete_handshake(bearing, state, &initiator_did)
                    .await
                    .map_err(|e| {
                        let msg = format!(
                            "key confirmation over bootstrap stream '{}' for {} failed: {}",
                            bootstrap_url, remote_device_id, e
                        );
                        error!("{}", msg);
                        TunnelError::ConnectError(msg)
                    })?;

            // peer_addr is None for bootstrap-backed tunnels. Instead, we hand
            // the tunnel a bootstrap context so that subsequent Open/ROpen
            // reconnects replay the same nested transport via the tunnel
            // framework (the RTCP v4 bootstrap transport rule).
            let bootstrap_ctx = RTcpBootstrapCtx {
                url: bootstrap_url_parsed,
                tunnel_manager: tunnel_manager.clone(),
            };
            let tunnel = RTcpTunnel::new(
                self.stream_helper.clone(),
                self.this_device_did.clone(),
                &remote_stack,
                responder_identity.address_resolution.clone(),
                true,
                encrypted_stream,
                None,
                Some(bootstrap_ctx),
                aes_key,
                &self.security,
                self.listener.clone(),
                self.runtime_tasks.read().unwrap().clone(),
            );
            tunnel.set_identity(&responder_canonical_did, responder_trust);
            if let Err(err) = self
                .tunnel_map
                .register_outbound_if_absent(&tunnel_key, tunnel.clone(), name_binding.as_ref())
                .await
            {
                tunnel.close().await;
                match err {
                    OutboundRegisterError::Existing(existing) => {
                        debug!(
                            "Reuse tunnel {} after bootstrap build raced with another creator",
                            tunnel_key.as_str()
                        );
                        return Ok(Box::new(existing));
                    }
                    OutboundRegisterError::BindingConflict(conflict) => {
                        let msg = format!(
                            "rtcp target {} rejected by one-to-one name binding: {}",
                            target_device_id, conflict
                        );
                        warn!("{}", msg);
                        return Err(TunnelError::DocumentError(msg));
                    }
                    OutboundRegisterError::Stopped => {
                        return Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()));
                    }
                    OutboundRegisterError::AuthorityNegative(reason) => {
                        let msg = format!(
                            "rtcp target {} rejected by authority admission: {}",
                            target_device_id, reason
                        );
                        warn!("{}", msg);
                        return Err(TunnelError::DocumentError(msg));
                    }
                }
            }
            info!(
                "create tunnel {} instance {} ok via bootstrap url {}",
                tunnel_key.as_str(),
                tunnel.instance_id(),
                bootstrap_url
            );

            let result: TunnelResult<Box<dyn TunnelBox>> = Ok(Box::new(tunnel.clone()));
            let tunnel_map = self.tunnel_map.clone();
            let run_tunnel = tunnel.clone();
            let run_tunnel_key = tunnel_key.clone();
            if !self.spawn_runtime_task(async move {
                debug!(
                    "RTcp tunnel {} established (bootstrap), tunnel running",
                    run_tunnel_key.as_str()
                );
                run_tunnel.run().await;
                tunnel_map
                    .remove_if_current(&run_tunnel_key, &run_tunnel)
                    .await;
                info!("RTcp tunnel {} end", run_tunnel_key.as_str());
            }) {
                self.tunnel_map
                    .remove_if_current(&tunnel_key, &tunnel)
                    .await;
                tunnel.close().await;
                return Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()));
            }

            return result;
        }

        // 1） Resolve with the scope produced by the verified handshake
        // identity. name-client applies its RFC 8305 / addr-rtt ordering after
        // enforcing the DeviceInfo policy.
        let resolve_name = responder_identity.address_resolution.target_did.to_string();
        debug!(
            "resolve remote device {} (canonical {}) ips by {} with target_kind={:?}, zone_relation={:?}",
            target_device_id,
            remote_device_id,
            resolve_name,
            responder_identity.address_resolution.options.target_kind(),
            responder_identity
                .address_resolution
                .options
                .zone_relation(),
        );

        let resolution = &responder_identity.address_resolution;
        let candidate_ips = match resolution.resolve_ips().await {
            Ok(ips) if !ips.is_empty() => ips,
            Ok(_) if resolution.sn_nat_direct_ipv4.is_some() => {
                let msg = format!("no direct RTCP address for SN-backed NAT zone {resolve_name}");
                info!("{msg}");
                return Err(TunnelError::ConnectError(msg));
            }
            Ok(_) => {
                let msg = format!(
                    "cann't resolve remote device {} ip by {}: empty address list",
                    target_device_id, resolve_name
                );
                error!("{}", msg);
                return Err(TunnelError::DocumentError(msg));
            }
            Err(err) => {
                let msg = format!(
                    "cann't resolve remote device {} ip by {}: {}",
                    target_device_id, resolve_name, err
                );
                error!("{}", msg);
                return Err(TunnelError::DocumentError(msg));
            }
        };

        let port = remote_stack.stack_port;
        let candidate_addrs: Vec<SocketAddr> = candidate_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        let mut connect_errors = Vec::new();

        let mut attempts = FuturesUnordered::new();
        let mut next_addr_index = 0usize;
        if let Some(remote_addr) = candidate_addrs.get(next_addr_index).copied() {
            attempts.push(self.create_direct_tunnel_attempt(
                &remote_stack,
                &responder_identity,
                remote_addr,
            ));
            next_addr_index += 1;
        }

        while !attempts.is_empty() || next_addr_index < candidate_addrs.len() {
            let attempt_result = if next_addr_index < candidate_addrs.len() {
                tokio::select! {
                    result = attempts.next(), if !attempts.is_empty() => result,
                    _ = tokio::time::sleep(DIRECT_CONNECT_ATTEMPT_DELAY) => {
                        let remote_addr = candidate_addrs[next_addr_index];
                        attempts.push(self.create_direct_tunnel_attempt(
                            &remote_stack,
                            &responder_identity,
                            remote_addr,
                        ));
                        next_addr_index += 1;
                        continue;
                    }
                }
            } else {
                attempts.next().await
            };

            match attempt_result {
                Some(Ok(attempt)) => {
                    let tunnel = attempt.tunnel;
                    if let Err(err) = self
                        .tunnel_map
                        .register_outbound_if_absent(
                            &tunnel_key,
                            tunnel.clone(),
                            name_binding.as_ref(),
                        )
                        .await
                    {
                        tunnel.close().await;
                        match err {
                            OutboundRegisterError::Existing(existing) => {
                                debug!(
                                    "Reuse tunnel {} after direct build raced with another creator",
                                    tunnel_key.as_str()
                                );
                                return Ok(Box::new(existing));
                            }
                            OutboundRegisterError::BindingConflict(conflict) => {
                                let msg = format!(
                                    "rtcp target {} rejected by one-to-one name binding: {}",
                                    target_device_id, conflict
                                );
                                warn!("{}", msg);
                                return Err(TunnelError::DocumentError(msg));
                            }
                            OutboundRegisterError::Stopped => {
                                return Err(TunnelError::InvalidState(
                                    RTCP_STOPPED_REASON.to_string(),
                                ));
                            }
                            OutboundRegisterError::AuthorityNegative(reason) => {
                                let msg = format!(
                                    "rtcp target {} rejected by authority admission: {}",
                                    target_device_id, reason
                                );
                                warn!("{}", msg);
                                return Err(TunnelError::DocumentError(msg));
                            }
                        }
                    }
                    info!(
                        "create tunnel {} instance {} ok, remote addr is {}",
                        tunnel_key.as_str(),
                        tunnel.instance_id(),
                        attempt.remote_addr
                    );

                    let result: TunnelResult<Box<dyn TunnelBox>> = Ok(Box::new(tunnel.clone()));
                    let tunnel_map = self.tunnel_map.clone();
                    let run_tunnel = tunnel.clone();
                    let run_tunnel_key = tunnel_key.clone();
                    if !self.spawn_runtime_task(async move {
                        debug!(
                            "RTcp tunnel {} established, tunnel running",
                            run_tunnel_key.as_str()
                        );
                        run_tunnel.run().await;

                        // remove tunnel from manager
                        tunnel_map
                            .remove_if_current(&run_tunnel_key, &run_tunnel)
                            .await;

                        info!("RTcp tunnel {} end", run_tunnel_key.as_str());
                    }) {
                        self.tunnel_map
                            .remove_if_current(&tunnel_key, &tunnel)
                            .await;
                        tunnel.close().await;
                        return Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()));
                    }

                    return result;
                }
                Some(Err(err)) => connect_errors.push(err),
                None => {}
            }
        }

        Err(TunnelError::ConnectError(format!(
            "connect to remote {} failed after trying all candidates: {}",
            target_device_id,
            connect_errors.join("; ")
        )))
    }

    async fn compute_tunnel_key(&self, remote_stack: &RTcpTargetStackEP) -> TunnelResult<String> {
        let remote_dev_did = self
            .resolve_remote_tunnel_dev_did(&remote_stack.did)
            .await?;
        Ok(self.format_tunnel_key(
            &remote_dev_did,
            remote_stack.bootstrap_stream_url.as_deref(),
        ))
    }

    pub async fn probe_url(
        self: &Arc<Self>,
        url: &Url,
        options: &TunnelProbeOptions,
    ) -> TunnelResult<TunnelUrlStatus> {
        let normalized = normalize_tunnel_url(url);
        let now = crate::tunnel_mgr::now_ms();
        let stack_id = url.authority();
        if stack_id.is_empty() {
            return Ok(unreachable_status(
                url,
                &normalized,
                now,
                TunnelUrlStatusSource::FreshProbe,
                "rtcp url has no remote stack id".to_string(),
            ));
        }
        let remote_stack = match parse_rtcp_stack_id_checked(stack_id) {
            Ok(s) => s,
            Err(e) => {
                return Ok(unreachable_status(
                    url,
                    &normalized,
                    now,
                    TunnelUrlStatusSource::FreshProbe,
                    format!("invalid rtcp stack id '{}': {}", stack_id, e),
                ));
            }
        };
        let tunnel_key = match self.compute_tunnel_key(&remote_stack).await {
            Ok(key) => key,
            Err(e) => {
                return Ok(unreachable_status(
                    url,
                    &normalized,
                    now,
                    TunnelUrlStatusSource::FreshProbe,
                    format!("compute_tunnel_key: {}", e),
                ));
            }
        };
        let timeout_dur = Duration::from_millis(options.timeout_ms_or_default());

        // 1. Existing tunnel: ping it (force_probe just bypasses the
        //    manager-level cache freshness check; we still ping the same
        //    tunnel rather than building a second one).
        if let Some(tunnel) = self.tunnel_map.get_tunnel(&tunnel_key).await {
            if !tunnel.is_closed() {
                match tunnel.ping_rtt(timeout_dur).await {
                    Ok(d) => {
                        let mut s = reachable_status(
                            url,
                            &normalized,
                            now,
                            TunnelUrlStatusSource::ExistingTunnel,
                            Some(d.as_millis() as u64),
                        );
                        s.runtime_tunnel_key = Some(tunnel_key);
                        return Ok(s);
                    }
                    Err(e) => {
                        let mut s = unreachable_status(
                            url,
                            &normalized,
                            now,
                            TunnelUrlStatusSource::ExistingTunnel,
                            format!("ping_rtt: {}", e),
                        );
                        s.runtime_tunnel_key = Some(tunnel_key);
                        return Ok(s);
                    }
                }
            }
        }

        // 2. No existing tunnel: try to build one and ping it. The key above
        //    comes from a resolution made for this probe, so a tunnel that an
        //    earlier resolution of the name still points at is not the one
        //    being probed: make create_tunnel resolve again instead of
        //    handing that one out.
        self.peer_identities.remove(&remote_stack.did.to_string());
        match self.create_tunnel(Some(stack_id)).await {
            Ok(_tunnel_box) => {
                // Tunnel-instance presence alone is not proof of reachability:
                // the requirement (§9.3) demands a ping/pong-confirmed RTT
                // before we mark the URL Reachable. Build-then-ping fail
                // must surface as Unreachable with the ping reason.
                let tunnel = match self.tunnel_map.get_tunnel(&tunnel_key).await {
                    Some(t) => t,
                    None => {
                        let mut s = unreachable_status(
                            url,
                            &normalized,
                            now,
                            TunnelUrlStatusSource::FreshProbe,
                            "tunnel created but not registered in tunnel_map".to_string(),
                        );
                        s.runtime_tunnel_key = Some(tunnel_key);
                        return Ok(s);
                    }
                };
                match tunnel.ping_rtt(timeout_dur).await {
                    Ok(d) => {
                        let mut s = reachable_status(
                            url,
                            &normalized,
                            now,
                            TunnelUrlStatusSource::FreshProbe,
                            Some(d.as_millis() as u64),
                        );
                        s.runtime_tunnel_key = Some(tunnel_key);
                        Ok(s)
                    }
                    Err(e) => {
                        let mut s = unreachable_status(
                            url,
                            &normalized,
                            now,
                            TunnelUrlStatusSource::FreshProbe,
                            format!("ping_rtt after create: {}", e),
                        );
                        s.runtime_tunnel_key = Some(tunnel_key);
                        Ok(s)
                    }
                }
            }
            Err(e) => {
                let mut s = unreachable_status(
                    url,
                    &normalized,
                    now,
                    TunnelUrlStatusSource::FreshProbe,
                    format!("create_tunnel: {}", e),
                );
                s.runtime_tunnel_key = Some(tunnel_key);
                Ok(s)
            }
        }
    }

    async fn close_tunnel_for_url(&self, url: &Url, reason: &str) {
        let stack_id = url.authority();
        let remote_stack = match parse_rtcp_stack_id_checked(stack_id) {
            Ok(stack) => stack,
            Err(err) => {
                warn!("cannot close RTCP tunnel for invalid URL {}: {}", url, err);
                return;
            }
        };
        let tunnel_key = match self.compute_tunnel_key(&remote_stack).await {
            Ok(key) => key,
            Err(TunnelError::SelfTunnel(_)) => return,
            Err(err) => {
                warn!("cannot compute RTCP tunnel key for close {}: {}", url, err);
                return;
            }
        };
        if let Some(tunnel) = self.tunnel_map.get_tunnel(&tunnel_key).await {
            warn!(
                "closing RTCP tunnel {} instance {} after {} (age {:?})",
                tunnel_key,
                tunnel.instance_id(),
                reason,
                tunnel.created_at.elapsed()
            );
            tunnel.close().await;
            self.tunnel_map
                .remove_if_current(&tunnel_key, &tunnel)
                .await;
        }
    }
}

#[derive(Debug)]
enum InitiatorKeyConfirmationError {
    Timeout(TunnelError),
    Failed(TunnelError),
}

impl InitiatorKeyConfirmationError {
    fn is_timeout(&self) -> bool {
        matches!(self, Self::Timeout(_))
    }

    fn as_tunnel_error(&self) -> &TunnelError {
        match self {
            Self::Timeout(e) | Self::Failed(e) => e,
        }
    }
}

impl fmt::Display for InitiatorKeyConfirmationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_tunnel_error())
    }
}

// v4 initiator-side handshake completion.
//
// Runs after the initiator has sent the plaintext Hello. Reads HelloAck
// in the clear off the still-unwrapped bearing stream, verifies the
// responder's signed ack_token (audience tag, identity, and the
// `peer_xpub` binding to *this* initiator's ephemeral key), derives the
// session keys via HKDF, wraps the stream, and then sends an AEAD-
// protected HelloAckConfirm echoing the challenge.
//
// On success returns the wrapped EncryptedStream and the AES key.
async fn initiator_complete_handshake(
    bearing: RTcpBearingStream,
    state: InitiatorHandshakeState,
    initiator_did: &str,
) -> Result<(EncryptedStream<RTcpBearingStream>, [u8; 32]), InitiatorKeyConfirmationError> {
    let mut bearing = bearing;

    let pkg = timeout(
        HELLO_HANDSHAKE_TIMEOUT,
        RTcpTunnelPackage::read_package(Pin::new(&mut bearing), false, "hello_ack"),
    )
    .await
    .map_err(|_| {
        InitiatorKeyConfirmationError::Timeout(TunnelError::ReasonError(
            "HelloAck read timed out; peer did not complete v4 handshake".to_string(),
        ))
    })?
    .map_err(|e| {
        let detail = if e.kind() == ErrorKind::UnexpectedEof {
            format!(
                "{}; peer closed before sending HelloAck, likely because it rejected the Hello or uses an incompatible RTCP handshake",
                e
            )
        } else {
            e.to_string()
        };
        InitiatorKeyConfirmationError::Failed(TunnelError::ReasonError(format!(
            "HelloAck read error: {}",
            detail
        )))
    })?;

    let ack = match pkg {
        RTcpTunnelPackage::HelloAck(p) => p,
        other => {
            return Err(InitiatorKeyConfirmationError::Failed(
                TunnelError::ReasonError(format!("expected HelloAck, got {:?}", other)),
            ));
        }
    };

    // Cross-check: the responder's self-reported id must match the
    // `to` we signed into the tunnel token. A mismatch here would
    // indicate either a misconfigured peer or a MitM trying to stand
    // up a tunnel under a different identity than we asked for.
    if ack.body.responder_id != state.responder_did {
        return Err(InitiatorKeyConfirmationError::Failed(
            TunnelError::ReasonError(format!(
                "HelloAck responder_id {} not equal to expected {}",
                ack.body.responder_id, state.responder_did
            )),
        ));
    }

    // Verify the responder's signed ack_token. This is what binds the
    // responder's ephemeral X25519 public key to its long-term Ed25519
    // identity (the only key the initiator could have looked up before
    // the handshake started).
    let responder_pk = DecodingKey::from_ed_der(&state.responder_ed25519_pk_der);
    let (responder_xpub_bytes, ack_payload) = RTcpInner::verify_ack_token(
        &ack.body.ack_token,
        &responder_pk,
        &state.responder_did,
        initiator_did,
        &state.my_xpub_hex,
    )
    .map_err(|e| InitiatorKeyConfirmationError::Failed(e))?;

    let responder_xpub_hex: String = responder_xpub_bytes.encode_hex();

    let (aes_key, iv) = RTcpInner::derive_session_secrets(
        state.my_secret,
        responder_xpub_bytes,
        initiator_did,
        &state.responder_did,
        &state.initiator_canonical_did,
        &state.responder_canonical_did,
        &state.my_xpub_hex,
        &responder_xpub_hex,
        &state.my_nonce_hex,
        &ack_payload.nonce,
    );
    let mut encrypted_stream =
        EncryptedStream::new_control(bearing, &aes_key, &iv, EncryptionRole::Initiator);

    let confirm = RTcpHelloAckConfirmPackage::new(ack.seq, ack.body.challenge.clone());
    timeout(
        HELLO_HANDSHAKE_TIMEOUT,
        RTcpTunnelPackage::send_package(Pin::new(&mut encrypted_stream), confirm),
    )
    .await
    .map_err(|_| {
        InitiatorKeyConfirmationError::Timeout(TunnelError::ReasonError(
            "HelloAckConfirm send timed out".to_string(),
        ))
    })?
    .map_err(|e| {
        InitiatorKeyConfirmationError::Failed(TunnelError::ReasonError(format!(
            "HelloAckConfirm send error: {}",
            e
        )))
    })?;

    let final_result = timeout(
        HELLO_HANDSHAKE_TIMEOUT,
        RTcpTunnelPackage::read_package(Pin::new(&mut encrypted_stream), false, "tunnel_result"),
    )
    .await
    .map_err(|_| {
        InitiatorKeyConfirmationError::Timeout(TunnelError::ReasonError(
            "TunnelResult read timed out; responder did not finish admission".to_string(),
        ))
    })?
    .map_err(|e| {
        InitiatorKeyConfirmationError::Failed(TunnelError::ReasonError(format!(
            "TunnelResult read error: {}",
            e
        )))
    })?;

    let final_result = match final_result {
        RTcpTunnelPackage::TunnelResult(result) if result.seq == ack.seq => result,
        RTcpTunnelPackage::TunnelResult(result) => {
            return Err(InitiatorKeyConfirmationError::Failed(
                TunnelError::ReasonError(format!(
                    "TunnelResult seq {} does not match HelloAck seq {}",
                    result.seq, ack.seq
                )),
            ));
        }
        other => {
            return Err(InitiatorKeyConfirmationError::Failed(
                TunnelError::ReasonError(format!("expected TunnelResult, got {:?}", other)),
            ));
        }
    };
    if !final_result.body.accepted {
        let reason = if final_result.body.reason.is_empty() {
            "responder rejected tunnel".to_string()
        } else {
            final_result.body.reason
        };
        return Err(InitiatorKeyConfirmationError::Failed(
            TunnelError::ConnectError(reason),
        ));
    }

    Ok((encrypted_stream, aes_key))
}

async fn responder_send_tunnel_result(
    stream: &mut EncryptedStream<RTcpBearingStream>,
    seq: u32,
    accepted: bool,
    reason: impl Into<String>,
) -> Result<(), TunnelError> {
    let package = if accepted {
        RTcpTunnelResultPackage::accepted(seq)
    } else {
        RTcpTunnelResultPackage::rejected(seq, reason)
    };
    timeout(
        HELLO_HANDSHAKE_TIMEOUT,
        RTcpTunnelPackage::send_package(Pin::new(stream), package),
    )
    .await
    .map_err(|_| TunnelError::ReasonError("TunnelResult send timed out".to_string()))?
    .map_err(|e| TunnelError::ReasonError(format!("TunnelResult send error: {}", e)))
}

// v4 responder-side key confirmation, post-key-derivation.
//
// Runs after the responder has shipped HelloAck plaintext, derived the
// session keys, and wrapped the bearing stream. Reads HelloAckConfirm
// (an AEAD record) and rejects any echo that doesn't match the
// `expected_challenge` the responder sent in HelloAck. A peer without
// the right session key cannot decrypt the confirm record at all, let
// alone produce one with a matching echo.
async fn responder_key_confirmation(
    stream: &mut EncryptedStream<RTcpBearingStream>,
    expected_challenge: &str,
) -> Result<(), TunnelError> {
    let pkg = timeout(
        HELLO_HANDSHAKE_TIMEOUT,
        RTcpTunnelPackage::read_package(Pin::new(stream), false, "hello_ack_confirm"),
    )
    .await
    .map_err(|_| {
        TunnelError::ReasonError(
            "HelloAckConfirm read timed out; peer may be a replayer without the AEAD key"
                .to_string(),
        )
    })?
    .map_err(|e| TunnelError::ReasonError(format!("HelloAckConfirm read error: {}", e)))?;

    let confirm = match pkg {
        RTcpTunnelPackage::HelloAckConfirm(p) => p,
        other => {
            return Err(TunnelError::ReasonError(format!(
                "expected HelloAckConfirm, got {:?}",
                other
            )));
        }
    };
    if confirm.body.challenge_echo != expected_challenge {
        return Err(TunnelError::ReasonError(
            "HelloAckConfirm challenge_echo mismatch; key confirmation failed".to_string(),
        ));
    }

    Ok(())
}

// Per-tunnel cap on concurrent inbound stream establishments (Open packets
// waiting for the peer's HelloStream). Protocol-level quota: prevents a
// malicious or misbehaving peer from exhausting memory by initiating
// streams and never completing them.
const OPEN_RESULT_OK: u32 = 0;
const OPEN_RESULT_QUOTA: u32 = 1;
const OPEN_RESULT_RECONNECT_FAILED: u32 = 2;
const OPEN_RESULT_WRONG_DIRECTION: u32 = 3;
const OPEN_RESULT_TIMEOUT: u32 = 4;
const OPEN_RESULT_AUTHORIZATION_REJECTED: u32 = 5;
const OPEN_RESULT_INVALID_STREAM_ID: u32 = 6;
const OPEN_RESULT_DUPLICATE_STREAM_ID: u32 = 7;
const OPEN_RESULT_RATE_LIMITED: u32 = 8;
const OPEN_RESULT_KEY_EPOCH_EXHAUSTED: u32 = 9;
const MAX_RTCP_TUNNEL_AGE: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, thiserror::Error)]
#[error("peer rejected {operation}, result={code}")]
struct RtcpStreamAdmissionError {
    operation: &'static str,
    code: u32,
}

fn stream_admission_error(operation: &'static str, code: u32) -> std::io::Error {
    let kind = if matches!(code, OPEN_RESULT_RATE_LIMITED | OPEN_RESULT_QUOTA) {
        ErrorKind::WouldBlock
    } else {
        ErrorKind::ConnectionRefused
    };
    std::io::Error::new(kind, RtcpStreamAdmissionError { operation, code })
}

struct StreamRequestRateState {
    tokens: f64,
    last_refill: Instant,
}

// Alias for the RTCP tunnel bearing stream. It's a boxed trait object so the
// tunnel can be carried by either a direct TcpStream (the classic path) or by
// an arbitrary stream produced by the tunnel framework (the `params@remote`
// bootstrap path).
type RTcpBearingStream = Box<dyn AsyncStream>;

// Captures the ingredients needed to rebuild a new stream leg over the same
// nested transport that brought up the tunnel itself: the bootstrap URL
// (parsed once to avoid reparsing on every Open/ROpen) and the tunnel
// framework entry point used to materialize new streams from it.
#[derive(Clone)]
struct RTcpBootstrapCtx {
    url: Url,
    tunnel_manager: TunnelManager,
}

#[derive(Clone)]
struct RTcpTunnel {
    instance_id: u64,
    build_helper: RTcpStreamBuildHelper,
    remote_stack: RTcpTargetStackEP,
    // Bound to the verified handshake identity and copied unchanged from the
    // initial address lookup. Reconnects must not reconstruct scope from the
    // target name or fall back to the context-free resolver API.
    address_resolution: RtcpAddressResolutionContext,
    can_direct: bool,
    // Direct reconnect target for tunnels carried by a direct TCP socket. None
    // when the tunnel was bootstrapped through a nested stream URL and the
    // bootstrap transport must be replayed instead of opening TCP to peer_addr.
    //
    // The inner address is mutated by build_reconnect_stream when a fresh
    // OpenStream successfully races to a different IP than the one that won
    // the original tunnel handshake. This is what gives every OpenStream a
    // chance to re-select among the device's currently advertised IPs (see
    // doc/arch/gateway/服务的多链路选择.md §6.5 / §17.1) instead of being
    // permanently locked to whichever IP the first race picked.
    peer_addr: Option<Arc<std::sync::Mutex<SocketAddr>>>,
    // When set, Open/ROpen reconnect paths build new stream legs via
    // `tunnel_manager.open_stream_by_url(bootstrap_stream_url)` instead of a
    // direct TCP connect. The same bootstrap that brought up the tunnel is
    // reused to bring up each subsequent business stream so nested-remote
    // tunnels keep working end-to-end.
    bootstrap: Option<RTcpBootstrapCtx>,
    this_device: DID,
    canonical_remote_did: Arc<std::sync::RwLock<String>>,
    identity_trust: Arc<std::sync::RwLock<RtcpIdentityTrust>>,
    aes_key: [u8; 32],
    write_stream: Arc<Mutex<WriteHalf<EncryptedStream<RTcpBearingStream>>>>,
    read_stream: Arc<Mutex<ReadHalf<EncryptedStream<RTcpBearingStream>>>>,

    // Set before an authenticated inbound replacement is published. Every
    // operation checks it before allocating waiters, reconnecting, or sending
    // another control record.
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,

    next_seq: Arc<AtomicU32>,
    listener: RTcpListenerRef,
    // Tunnel-level Open/ROpen work belongs to the owning RTcp runtime. A weak
    // reference avoids a task-set -> task -> tunnel -> task-set ownership
    // cycle while still letting shutdown reject and await all derived work.
    runtime_tasks: std::sync::Weak<RTcpRuntimeTasks>,

    // Use to deliver the OpenResp result code back to the open stream waiter.
    // The result code (0 = success, non-zero = rejection, e.g. quota
    // exhausted) must reach the initiator so it can fail fast instead of
    // optimistically connecting and producing a "late HelloStream" on the peer.
    open_resp_waiters: Arc<Mutex<HashMap<u32, oneshot::Sender<u32>>>>,

    // Same fail-fast channel for the ROpen path: a non-zero ROpenResp tells
    // the initiator that no HelloStream is coming, so it can drop its
    // wait-HelloStream slot immediately instead of stalling for the full
    // 30s STREAM_WAIT_TIMEOUT.
    ropen_resp_waiters: Arc<Mutex<HashMap<u32, oneshot::Sender<u32>>>>,

    // Keys registered in the stack-wide RTcpStreamBuildHelper by this tunnel.
    // Closing the tunnel removes them so waiters wake promptly instead of
    // waiting for STREAM_WAIT_TIMEOUT.
    pending_wait_stream_keys: Arc<Mutex<HashSet<String>>>,

    // Per-tunnel concurrency quota for inbound Open requests.
    inbound_build_slots: Arc<Semaphore>,
    inbound_request_rate: Arc<Mutex<StreamRequestRateState>>,
    stream_requests_per_second: u32,
    stream_request_burst: u32,
    max_datagram_bytes: usize,
    max_stream_ids_per_tunnel: usize,
    used_stream_ids: Arc<Mutex<HashSet<[u8; 16]>>>,
    created_at: Instant,
    idle_probe: Duration,
    pong_timeout: Duration,
    idle_timeout: Option<Duration>,
    // Milliseconds since created_at of the last received control package and
    // of the last stream use; read by the liveness monitor started in run().
    last_rx_ms: Arc<AtomicU64>,
    last_use_ms: Arc<AtomicU64>,

    // Pong waiters for RTT-aware probes. `ping_rtt` registers a waiter
    // keyed by the ping seq before sending; when the matching Pong
    // arrives, `process_package` notifies the waiter. The classic
    // `ping()` path still uses seq 0 with no waiter, so its Pongs are
    // simply dropped here (preserving existing behaviour).
    pong_waiters: Arc<Mutex<HashMap<u32, oneshot::Sender<()>>>>,
}

impl RTcpTunnel {
    // The EncryptedStream wrapping happens in create_tunnel / on_new_tunnel
    // so the v4 key-confirmation handshake (HelloAck / HelloAckConfirm)
    // can run over AEAD records before the tunnel is published to the map.
    // The caller is therefore responsible for picking the correct
    // EncryptionRole when building `encrypted_stream`.
    pub fn new(
        build_helper: RTcpStreamBuildHelper,
        this_device: DID,
        remote_stack: &RTcpTargetStackEP,
        address_resolution: RtcpAddressResolutionContext,
        can_direct: bool,
        encrypted_stream: EncryptedStream<RTcpBearingStream>,
        peer_addr: Option<SocketAddr>,
        bootstrap: Option<RTcpBootstrapCtx>,
        aes_key: [u8; 32],
        security: &RtcpSecurityConfig,
        listener: RTcpListenerRef,
        runtime_tasks: std::sync::Weak<RTcpRuntimeTasks>,
    ) -> Self {
        let limits = &security.limits;
        let liveness = &security.liveness;
        let (read_stream, write_stream) = tokio::io::split(encrypted_stream);
        //let (read_stream,write_stream) =  tokio::io::split(stream);
        let this_remote_stack = remote_stack.clone();

        //this_remote_stack.stack_port = 0;
        let peer_addr = peer_addr.map(|addr| Arc::new(std::sync::Mutex::new(addr)));

        Self {
            instance_id: NEXT_RTCP_TUNNEL_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            build_helper,
            remote_stack: this_remote_stack,
            address_resolution,
            can_direct, //Considering the limit of port mapping, the default configuration is configured as "NoDirect" mode
            peer_addr,
            bootstrap,
            this_device: this_device,
            canonical_remote_did: Arc::new(std::sync::RwLock::new(remote_stack.did.to_string())),
            identity_trust: Arc::new(std::sync::RwLock::new(RtcpIdentityTrust::KeyDid)),
            aes_key: aes_key,
            read_stream: Arc::new(Mutex::new(read_stream)),
            write_stream: Arc::new(Mutex::new(write_stream)),

            closed: Arc::new(AtomicBool::new(false)),
            close_notify: Arc::new(Notify::new()),
            next_seq: Arc::new(AtomicU32::new(0)),
            listener,
            runtime_tasks,
            open_resp_waiters: Arc::new(Mutex::new(HashMap::new())),
            ropen_resp_waiters: Arc::new(Mutex::new(HashMap::new())),
            pending_wait_stream_keys: Arc::new(Mutex::new(HashSet::new())),
            inbound_build_slots: Arc::new(Semaphore::new(
                limits.max_pending_stream_builds_per_tunnel,
            )),
            inbound_request_rate: Arc::new(Mutex::new(StreamRequestRateState {
                tokens: f64::from(limits.stream_request_burst),
                last_refill: Instant::now(),
            })),
            stream_requests_per_second: limits.stream_requests_per_second,
            stream_request_burst: limits.stream_request_burst,
            max_datagram_bytes: limits.max_datagram_bytes,
            max_stream_ids_per_tunnel: limits.max_stream_ids_per_tunnel,
            used_stream_ids: Arc::new(Mutex::new(HashSet::new())),
            created_at: Instant::now(),
            idle_probe: Duration::from_secs(liveness.idle_probe_secs),
            pong_timeout: Duration::from_secs(liveness.pong_timeout_secs),
            idle_timeout: can_direct.then(|| Duration::from_secs(liveness.idle_timeout_secs)),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            last_use_ms: Arc::new(AtomicU64::new(0)),
            pong_waiters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }

    fn mark_rx(&self) {
        self.last_rx_ms.store(self.elapsed_ms(), Ordering::Relaxed);
    }

    fn mark_use(&self) {
        self.last_use_ms.store(self.elapsed_ms(), Ordering::Relaxed);
    }

    fn since(&self, mark: &AtomicU64) -> Duration {
        Duration::from_millis(
            self.elapsed_ms()
                .saturating_sub(mark.load(Ordering::Relaxed)),
        )
    }

    // Initiator tunnels idle out; every tunnel probes a silent control
    // channel and closes when the peer no longer answers.
    async fn run_liveness_monitor(&self) {
        let tick = (self.idle_probe / 4).max(Duration::from_millis(20));
        loop {
            tokio::time::sleep(tick).await;
            if self.is_closed() {
                return;
            }
            if let Some(idle_timeout) = self.idle_timeout {
                if self.since(&self.last_use_ms) >= idle_timeout {
                    info!(
                        "RTcp tunnel {} instance {} idle for {:?}, closing",
                        self.remote_stack.did.to_string(),
                        self.instance_id,
                        idle_timeout
                    );
                    self.close().await;
                    return;
                }
            }
            if self.since(&self.last_rx_ms) >= self.idle_probe {
                if let Err(e) = self.ping_rtt_inner(self.pong_timeout).await {
                    warn!(
                        "RTcp tunnel {} instance {} liveness probe failed, closing: {}",
                        self.remote_stack.did.to_string(),
                        self.instance_id,
                        e
                    );
                    self.close().await;
                    return;
                }
            }
        }
    }

    fn spawn_runtime_task<F>(&self, future: F) -> bool
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let task_set = self.runtime_tasks.upgrade();
        if let Some(task_set) = task_set {
            if !task_set.spawn(future) {
                debug!(
                    "reject RTCP tunnel {} instance {} runtime task after shutdown started",
                    self.remote_stack.did.to_string(),
                    self.instance_id
                );
                false
            } else {
                true
            }
        } else {
            // Standalone RTcpTunnel values are used by focused tests.
            // Production tunnels always inherit the owned task set from
            // RTcpInner.
            task::spawn(future);
            true
        }
    }

    fn instance_id(&self) -> u64 {
        self.instance_id
    }

    fn is_same_instance(&self, other: &RTcpTunnel) -> bool {
        self.instance_id == other.instance_id
    }

    fn set_identity(&self, canonical_remote_did: &DID, trust: RtcpIdentityTrust) {
        *self.canonical_remote_did.write().unwrap() = canonical_remote_did.to_string();
        *self.identity_trust.write().unwrap() = trust;
    }

    fn identity_trust(&self) -> RtcpIdentityTrust {
        *self.identity_trust.read().unwrap()
    }

    fn upgrade_identity_trust(&self, trust: RtcpIdentityTrust) {
        let mut current = self.identity_trust.write().unwrap();
        if trust > *current {
            info!(
                "upgrade RTCP tunnel {} instance {} identity trust {} -> {}",
                self.remote_stack.did.to_string(),
                self.instance_id,
                *current,
                trust
            );
            *current = trust;
        }
    }

    // Synchronous first half of close. RTcpTunnelMap invokes this while
    // replacing the map entry so no caller can observe the new current tunnel
    // while the old instance still accepts new operations.
    fn mark_closed(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.inbound_build_slots.close();
            // notify_one stores a permit when run() has not entered notified()
            // yet, avoiding a lost wake-up between its closed check and select.
            self.close_notify.notify_one();
        }
    }

    pub async fn close(&self) {
        // Flag and wake the read loop before awaiting any locks or network I/O.
        self.mark_closed();

        // A closed tunnel can never accept another stream ID, so its replay
        // history is no longer security-sensitive. Clear it explicitly rather
        // than waiting for every cloned RTcpTunnel handle to be dropped.
        self.used_stream_ids.lock().await.clear();

        // Dropping the senders makes in-flight Open/ROpen/Ping callers fail
        // immediately. Removing this tunnel's HelloStream slots also wakes the
        // ROpen path after a successful ROpenResp has already consumed its
        // response waiter.
        self.open_resp_waiters.lock().await.clear();
        self.ropen_resp_waiters.lock().await.clear();
        self.pong_waiters.lock().await.clear();
        let wait_keys: Vec<String> = self.pending_wait_stream_keys.lock().await.drain().collect();
        for key in wait_keys {
            self.build_helper.remove_wait_stream(&key).await;
        }

        // Shutting down the write side sends FIN to the peer. The local run
        // loop exits independently through close_notify, even if the peer
        // keeps its write half open.
        let mut ws = self.write_stream.lock().await;
        use tokio::io::AsyncWriteExt;
        let _ = Pin::new(&mut *ws).shutdown().await;
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn ensure_active(&self) -> std::io::Result<()> {
        if self.is_closed() {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "rtcp tunnel closed",
            ))
        } else {
            Ok(())
        }
    }

    async fn send_tunnel_result(
        &self,
        seq: u32,
        accepted: bool,
        reason: impl Into<String>,
    ) -> Result<(), TunnelError> {
        let package = if accepted {
            RTcpTunnelResultPackage::accepted(seq)
        } else {
            RTcpTunnelResultPackage::rejected(seq, reason)
        };
        let mut write_stream = self.write_stream.lock().await;
        timeout(
            HELLO_HANDSHAKE_TIMEOUT,
            RTcpTunnelPackage::send_package(Pin::new(&mut *write_stream), package),
        )
        .await
        .map_err(|_| TunnelError::ReasonError("TunnelResult send timed out".to_string()))?
        .map_err(|e| TunnelError::ReasonError(format!("TunnelResult send error: {}", e)))
    }

    fn ensure_accepts_new_streams(&self) -> std::io::Result<()> {
        self.ensure_active()?;
        if self.created_at.elapsed() >= MAX_RTCP_TUNNEL_AGE {
            self.mark_closed();
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "rtcp tunnel key-use age budget exhausted",
            ));
        }
        Ok(())
    }

    pub fn get_key(&self) -> &[u8; 32] {
        return &self.aes_key;
    }

    fn next_seq(&self) -> u32 {
        self.next_seq.fetch_add(1, Ordering::SeqCst)
    }

    fn validate_stream_id(stream_id: &str) -> Result<[u8; 16], std::io::Error> {
        if stream_id.len() != 32 || !stream_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RTCP stream id must be exactly 32 hexadecimal characters",
            ));
        }
        hex::decode(stream_id)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?
            .try_into()
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "RTCP stream id must decode to 16 bytes",
                )
            })
    }

    fn derive_stream_secrets(
        &self,
        stream_id: &str,
        purpose: StreamPurpose,
    ) -> Result<([u8; 32], [u8; 16]), std::io::Error> {
        let stream_id = Self::validate_stream_id(stream_id)?;
        let purpose_byte = match purpose {
            StreamPurpose::Stream => 0,
            StreamPurpose::Datagram => 1,
        };
        let hk = Hkdf::<Sha256>::new(None, self.get_key());
        let context = [&[RTCP_PROTOCOL_VERSION][..], &stream_id, &[purpose_byte]].concat();
        let mut stream_key = [0u8; 32];
        let mut key_info = b"buckyos-rtcp stream key|".to_vec();
        key_info.extend_from_slice(&context);
        hk.expand(&key_info, &mut stream_key).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RTCP stream key KDF failed",
            )
        })?;
        let mut stream_iv = [0u8; 16];
        let mut iv_info = b"buckyos-rtcp stream iv|".to_vec();
        iv_info.extend_from_slice(&context);
        hk.expand(&iv_info, &mut stream_iv).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RTCP stream IV KDF failed",
            )
        })?;
        Ok((stream_key, stream_iv))
    }

    async fn consume_stream_request_token(&self) -> bool {
        let mut state = self.inbound_request_rate.lock().await;
        let now = Instant::now();
        let elapsed = now.duration_since(state.last_refill).as_secs_f64();
        state.tokens = (state.tokens + elapsed * f64::from(self.stream_requests_per_second))
            .min(f64::from(self.stream_request_burst));
        state.last_refill = now;
        if state.tokens < 1.0 {
            return false;
        }
        state.tokens -= 1.0;
        true
    }

    async fn admit_inbound_stream_build(
        &self,
        stream_id: &str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, u32> {
        self.ensure_accepts_new_streams()
            .map_err(|_| OPEN_RESULT_RECONNECT_FAILED)?;
        let stream_id =
            Self::validate_stream_id(stream_id).map_err(|_| OPEN_RESULT_INVALID_STREAM_ID)?;
        if self.used_stream_ids.lock().await.contains(&stream_id) {
            return Err(OPEN_RESULT_DUPLICATE_STREAM_ID);
        }
        if !self.consume_stream_request_token().await {
            return Err(OPEN_RESULT_RATE_LIMITED);
        }
        let permit = self
            .inbound_build_slots
            .clone()
            .try_acquire_owned()
            .map_err(|err| match err {
                TryAcquireError::NoPermits => OPEN_RESULT_QUOTA,
                TryAcquireError::Closed => OPEN_RESULT_RECONNECT_FAILED,
            })?;
        let mut used = self.used_stream_ids.lock().await;
        // Re-check active state under the same lock used for the final insert.
        // close() marks the tunnel first and then takes this lock to clear the
        // set, so no reservation can survive a concurrent close.
        self.ensure_accepts_new_streams()
            .map_err(|_| OPEN_RESULT_RECONNECT_FAILED)?;
        if used.contains(&stream_id) {
            return Err(OPEN_RESULT_DUPLICATE_STREAM_ID);
        }
        if used.len() >= self.max_stream_ids_per_tunnel {
            warn!(
                "RTCP tunnel {} instance {} stream ID key epoch exhausted at {} entries",
                self.remote_stack.did.to_string(),
                self.instance_id,
                used.len()
            );
            return Err(OPEN_RESULT_KEY_EPOCH_EXHAUSTED);
        }
        used.insert(stream_id);
        self.maybe_log_stream_id_usage(used.len());
        Ok(permit)
    }

    async fn reserve_outbound_stream_id(&self) -> Result<(String, [u8; 16]), std::io::Error> {
        self.ensure_accepts_new_streams()?;
        for _ in 0..16 {
            let bytes: [u8; 16] = rand::rng().random();
            let mut used = self.used_stream_ids.lock().await;
            // See the matching inbound check: close() clears only after
            // marking closed, and this final re-check prevents a late insert.
            self.ensure_accepts_new_streams()?;
            if used.len() >= self.max_stream_ids_per_tunnel {
                let used_count = used.len();
                drop(used);
                warn!(
                    "RTCP tunnel {} instance {} stream ID key epoch exhausted at {} entries; reconnect required",
                    self.remote_stack.did.to_string(),
                    self.instance_id,
                    used_count
                );
                self.close().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "rtcp tunnel stream ID key epoch exhausted; reconnect required",
                ));
            }
            if used.insert(bytes) {
                self.maybe_log_stream_id_usage(used.len());
                return Ok((hex::encode(bytes), bytes));
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a unique RTCP stream id",
        ))
    }

    fn maybe_log_stream_id_usage(&self, used: usize) {
        let warn_at = self.max_stream_ids_per_tunnel.saturating_mul(9) / 10;
        if used == warn_at.max(1) {
            warn!(
                "RTCP tunnel {} instance {} stream ID key epoch is nearing exhaustion: {}/{}",
                self.remote_stack.did.to_string(),
                self.instance_id,
                used,
                self.max_stream_ids_per_tunnel
            );
        }
    }

    async fn send_open_result(&self, seq: u32, code: u32) -> Result<(), anyhow::Error> {
        let mut write_stream = self.write_stream.lock().await;
        self.ensure_active()?;
        RTcpTunnelPackage::send_package(
            Pin::new(&mut *write_stream),
            RTcpOpenRespPackage::new(seq, code),
        )
        .await
    }

    async fn send_ropen_result(&self, seq: u32, code: u32) -> Result<(), anyhow::Error> {
        let mut write_stream = self.write_stream.lock().await;
        self.ensure_active()?;
        RTcpTunnelPackage::send_package(
            Pin::new(&mut *write_stream),
            RTcpROpenRespPackage::new(seq, code),
        )
        .await
    }

    async fn process_package(&self, package: RTcpTunnelPackage) -> Result<(), anyhow::Error> {
        self.ensure_active()?;
        match package {
            RTcpTunnelPackage::Ping(ping_package) => {
                //send pong
                let pong_package = RTcpPongPackage::new(ping_package.seq, 0);
                let mut write_stream = self.write_stream.lock().await;
                self.ensure_active()?;
                let write_stream = Pin::new(&mut *write_stream);
                let _ = RTcpTunnelPackage::send_package(write_stream, pong_package).await?;
                return Ok(());
            }
            RTcpTunnelPackage::ROpen(ropen_package) => {
                if !self.can_direct {
                    self.send_ropen_result(ropen_package.seq, OPEN_RESULT_WRONG_DIRECTION)
                        .await?;
                    return Ok(());
                }
                let permit = match self
                    .admit_inbound_stream_build(&ropen_package.body.stream_id)
                    .await
                {
                    Ok(permit) => permit,
                    Err(code) => {
                        let send_result = self.send_ropen_result(ropen_package.seq, code).await;
                        if code == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                            self.close().await;
                        }
                        send_result?;
                        return Ok(());
                    }
                };
                // ROpen may build a new transport leg and then hand the
                // stream to a long-lived listener. Keep the tunnel control
                // read loop free so concurrent Open/ROpen responses are not
                // head-of-line blocked behind that business stream.
                let this = self.clone();
                self.spawn_runtime_task(async move {
                    if let Err(e) = this.on_ropen(ropen_package, permit).await {
                        error!("RTcp on_ropen background task error: {}", e);
                    }
                });
                Ok(())
            }
            RTcpTunnelPackage::ROpenResp(ropen_resp_package) => {
                // Deliver the result code to the post_ropen waiter. A
                // non-zero result tells the initiator no HelloStream is
                // coming, so it can release its wait-HelloStream slot
                // immediately instead of stalling for the full 30s timeout.
                let waiter = self
                    .ropen_resp_waiters
                    .lock()
                    .await
                    .remove(&ropen_resp_package.seq);
                if let Some(sender) = waiter {
                    let _ = sender.send(ropen_resp_package.body.result);
                }
                if ropen_resp_package.body.result == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                    warn!(
                        "peer reports exhausted RTCP stream ID key epoch for tunnel {} instance {}; reconnect required",
                        self.remote_stack.did.to_string(),
                        self.instance_id
                    );
                    self.close().await;
                }
                Ok(())
            }
            RTcpTunnelPackage::Open(open_package) => self.on_open(open_package).await,
            RTcpTunnelPackage::OpenResp(open_resp_package) => {
                // Deliver the result code to the open_stream waiter so it
                // can distinguish success (0) from rejection (non-zero).
                let waiter = self
                    .open_resp_waiters
                    .lock()
                    .await
                    .remove(&open_resp_package.seq);
                if let Some(sender) = waiter {
                    let _ = sender.send(open_resp_package.body.result);
                } else {
                    warn!(
                        "Tunnel open stream waiter not found: seq={}",
                        open_resp_package.seq
                    );
                }

                if open_resp_package.body.result == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                    warn!(
                        "peer reports exhausted RTCP stream ID key epoch for tunnel {} instance {}; reconnect required",
                        self.remote_stack.did.to_string(),
                        self.instance_id
                    );
                    self.close().await;
                }

                Ok(())
            }
            RTcpTunnelPackage::Pong(pong_package) => {
                // Deliver to a registered RTT waiter if one exists for this
                // seq. Pongs from the classic `ping()` (seq 0, no waiter)
                // simply drop here.
                if let Some(sender) = self.pong_waiters.lock().await.remove(&pong_package.seq) {
                    let _ = sender.send(());
                }
                Ok(())
            }
            pkg_type @ _ => {
                error!("Unsupport tunnel package type: {:?}", pkg_type);
                Ok(())
            }
        }
    }

    // Builds a fresh stream leg to the remote RTCP listener so the caller can
    // send a HelloStream on it. This is the single choke point for v4's
    // "rebind transport semantics after remote nesting": bootstrap-backed
    // tunnels replay their nested transport via the tunnel framework, while
    // direct tunnels keep the classic `TcpStream::connect(peer_addr)` fast
    // path. Returns (stream, remote_addr, local_addr). `remote_addr` and
    // `local_addr` are synthetic placeholders on the bootstrap path because
    // there is no single authoritative TCP peer for a nested transport.
    async fn build_reconnect_stream(
        &self,
        stream_id: &str,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(Box<dyn AsyncStream>, SocketAddr, SocketAddr), std::io::Error> {
        self.ensure_active()?;
        if let Some(bootstrap) = self.bootstrap.as_ref() {
            let opened = match deadline {
                Some(deadline) => {
                    bootstrap
                        .tunnel_manager
                        .open_stream_by_url_with_timeout(
                            &bootstrap.url,
                            deadline.saturating_duration_since(tokio::time::Instant::now()),
                        )
                        .await
                }
                None => {
                    bootstrap
                        .tunnel_manager
                        .open_stream_by_url(&bootstrap.url)
                        .await
                }
            };
            let mut stream = opened.map_err(|e| {
                let kind = if matches!(e, TunnelError::ConnectTimeout(_)) {
                    ErrorKind::TimedOut
                } else {
                    ErrorKind::ConnectionRefused
                };
                std::io::Error::new(
                    kind,
                    format!(
                        "open bootstrap stream '{}' for rtcp reconnect failed: {}",
                        bootstrap.url, e
                    ),
                )
            })?;
            self.ensure_active()?;
            let hello = RTcpTunnelPackage::send_hello_stream(stream.as_mut(), stream_id);
            match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, hello)
                    .await
                    .map_err(|_| {
                        std::io::Error::new(ErrorKind::TimedOut, "RTCP hello stream timed out")
                    })?
                    .map_err(|err| std::io::Error::new(ErrorKind::Other, err.to_string()))?,
                None => hello
                    .await
                    .map_err(|err| std::io::Error::new(ErrorKind::Other, err.to_string()))?,
            };
            // No meaningful TCP peer/local addrs exist for a nested-transport
            // stream; upstream uses these only for logging and endpoint tags.
            let placeholder = SocketAddr::from(([0, 0, 0, 0], 0));
            return Ok((stream, placeholder, placeholder));
        }

        let peer_addr_handle = self.peer_addr.as_ref().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "rtcp tunnel has neither a direct peer address nor a bootstrap transport",
            )
        })?;

        // §6.5 of doc/arch/gateway/服务的多链路选择.md: every OpenStream is a
        // chance to re-select among the device's currently advertised IPs,
        // and the previously-winning IP is tried first. That IP is dialed
        // right away: looking the address list up again costs a document
        // resolution per stream (4-38 ms measured on a relayed OOD), so it
        // only happens once the previous IP has failed or stalled. The exact
        // scope/evidence from the verified handshake is reused; notably,
        // cross-zone and non-device targets remain no-Info for the tunnel's
        // whole lifetime.
        let last_addr = *peer_addr_handle.lock().unwrap();

        let stream = self
            .race_reconnect_candidates(peer_addr_handle, last_addr, stream_id)
            .await?;
        self.ensure_active()?;
        Ok(stream)
    }

    // The peer's currently advertised addresses other than `last_addr`, for
    // when `last_addr` no longer answers. Newly published permitted addresses
    // become reachable here without tearing down the control tunnel. A failed
    // lookup yields no fallback instead of an error: `last_addr` has already
    // been tried by the caller.
    async fn collect_fallback_candidates(&self, last_addr: SocketAddr) -> Vec<SocketAddr> {
        let port = self.remote_stack.stack_port;
        let resolve_name = self.address_resolution.target_did.to_string();
        let resolved = match self.address_resolution.resolve_ips().await {
            Ok(ips) => ips,
            Err(e) => {
                debug!(
                    "rtcp reconnect scoped resolve_ips({}) failed: {} -- no fallback beyond cached peer addr {}",
                    resolve_name, e, last_addr
                );
                Vec::new()
            }
        };

        resolved
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .filter(|addr| *addr != last_addr)
            .collect()
    }

    // Dial `last_addr`, then Happy-Eyeballs across the fallback list. Updates
    // the tunnel's tracked peer_addr to whichever candidate wins, so the next
    // OpenStream prefers it. Records per-IP outcomes into the addr-rtt
    // history so resolve_ips can rank future candidates.
    async fn race_reconnect_candidates(
        &self,
        peer_addr_handle: &Arc<std::sync::Mutex<SocketAddr>>,
        last_addr: SocketAddr,
        stream_id: &str,
    ) -> Result<(Box<dyn AsyncStream>, SocketAddr, SocketAddr), std::io::Error> {
        let raced = Self::race_reconnect_addrs(last_addr, stream_id, || {
            self.collect_fallback_candidates(last_addr)
        })
        .await;

        match raced {
            Ok((tcp_stream, remote_addr, local_addr, rtt)) => {
                Self::record_reconnect_outcome(
                    local_addr,
                    remote_addr,
                    ConnectionOutcome::Success {
                        rtt,
                        layer: MeasurementLayer::Application,
                    },
                );
                if let Ok(mut slot) = peer_addr_handle.lock() {
                    *slot = remote_addr;
                }
                Ok((
                    Box::new(tcp_stream) as Box<dyn AsyncStream>,
                    remote_addr,
                    local_addr,
                ))
            }
            Err(errors) => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                format!(
                    "rtcp reconnect to {} failed after trying all candidates: {}",
                    self.remote_stack.did.to_string(),
                    errors.join("; ")
                ),
            )),
        }
    }

    // Races stream legs to the peer's RTCP listener and returns the first
    // one that connected and sent its HelloStream.
    //
    // `last_addr` goes first and alone. `resolve_fallback` is called at most
    // once, and only after `last_addr` has failed or has not answered within
    // `DIRECT_CONNECT_ATTEMPT_DELAY`; a slow attempt keeps racing while the
    // fallback list is resolved and dialed. A failed attempt moves on to the
    // next candidate at once, the stagger delay only applies to attempts
    // that are still in flight.
    async fn race_reconnect_addrs<F, Fut>(
        last_addr: SocketAddr,
        stream_id: &str,
        resolve_fallback: F,
    ) -> Result<(TcpStream, SocketAddr, SocketAddr, Duration), Vec<String>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Vec<SocketAddr>>,
    {
        let mut attempts = FuturesUnordered::new();
        let mut errors: Vec<String> = Vec::new();
        let mut resolve_fallback = Some(resolve_fallback);
        // None until the fallback list has been resolved.
        let mut fallback: Option<std::collections::VecDeque<SocketAddr>> = None;

        attempts.push(Self::connect_reconnect_addr(last_addr, stream_id));

        loop {
            if !attempts.is_empty() {
                let nothing_left_to_start =
                    fallback.as_ref().is_some_and(|queue| queue.is_empty());
                let result = if nothing_left_to_start {
                    attempts.next().await
                } else {
                    tokio::select! {
                        result = attempts.next() => result,
                        // Still in flight after the stagger delay: bring in
                        // the next candidate alongside it.
                        _ = tokio::time::sleep(DIRECT_CONNECT_ATTEMPT_DELAY) => None,
                    }
                };
                match result {
                    Some(Ok(winner)) => return Ok(winner),
                    Some(Err((addr, err))) => errors.push(format!("{} => {}", addr, err)),
                    None => {}
                }
            }

            if let Some(resolve) = resolve_fallback.take() {
                let resolving = resolve();
                tokio::pin!(resolving);
                let resolved = loop {
                    tokio::select! {
                        result = attempts.next(), if !attempts.is_empty() => match result {
                            Some(Ok(winner)) => return Ok(winner),
                            Some(Err((addr, err))) => {
                                errors.push(format!("{} => {}", addr, err))
                            }
                            None => {}
                        },
                        resolved = &mut resolving => break resolved,
                    }
                };
                fallback = Some(resolved.into_iter().collect());
            }

            match fallback.as_mut().and_then(|queue| queue.pop_front()) {
                Some(addr) => attempts.push(Self::connect_reconnect_addr(addr, stream_id)),
                None if attempts.is_empty() => return Err(errors),
                None => {}
            }
        }
    }

    async fn connect_reconnect_addr(
        addr: SocketAddr,
        stream_id: &str,
    ) -> Result<(TcpStream, SocketAddr, SocketAddr, Duration), (SocketAddr, std::io::Error)> {
        let started_at = Instant::now();
        let connect_result = timeout(DIRECT_TCP_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
        let tcp_stream = match connect_result {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                let outcome = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => ConnectionOutcome::Refused,
                    _ => ConnectionOutcome::Unreachable,
                };
                Self::record_reconnect_outcome_for_failed_connect(addr, outcome);
                return Err((addr, e));
            }
            Err(_) => {
                Self::record_reconnect_outcome_for_failed_connect(
                    addr,
                    ConnectionOutcome::Timeout {
                        elapsed: started_at.elapsed(),
                    },
                );
                return Err((
                    addr,
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "tcp connect timed out after {:?}",
                            DIRECT_TCP_CONNECT_TIMEOUT
                        ),
                    ),
                ));
            }
        };
        if let Err(e) = RTcpInner::configure_tcp_keepalive(&tcp_stream) {
            debug!(
                "cannot configure TCP keepalive for reconnect {}: {}",
                addr, e
            );
        }
        crate::enable_tcp_nodelay(&tcp_stream);
        let remote_addr = tcp_stream.peer_addr().unwrap_or(addr);
        let local_addr = match tcp_stream.local_addr() {
            Ok(addr) => addr,
            Err(e) => return Err((addr, e)),
        };
        let mut tcp_stream = tcp_stream;
        if let Err(e) = RTcpTunnelPackage::send_hello_stream(&mut tcp_stream, stream_id).await {
            Self::record_reconnect_outcome(local_addr, remote_addr, ConnectionOutcome::Unreachable);
            return Err((addr, std::io::Error::new(ErrorKind::Other, e.to_string())));
        }
        let rtt = started_at.elapsed();
        Ok((tcp_stream, remote_addr, local_addr, rtt))
    }

    fn record_reconnect_outcome(
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        outcome: ConnectionOutcome,
    ) {
        if let Err(e) = record_connection_outcome(local_addr.ip(), remote_addr, outcome) {
            debug!(
                "record rtcp reconnect outcome {} -> {} failed: {}",
                local_addr, remote_addr, e
            );
        }
    }

    // Failed-connect path has no usable local_addr; addr-rtt history is keyed
    // on (local_ip, remote_addr), so without a local_ip we can only log.
    fn record_reconnect_outcome_for_failed_connect(
        remote_addr: SocketAddr,
        outcome: ConnectionOutcome,
    ) {
        debug!(
            "rtcp reconnect attempt to {} failed: {:?}",
            remote_addr, outcome
        );
    }

    async fn on_ropen(
        &self,
        ropen_package: RTcpROpenPackage,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(), anyhow::Error> {
        self.ensure_active()?;
        debug!(
            "RTcp tunnel ropen request: {:?}:{}, {:?}",
            ropen_package.body.dest_host, ropen_package.body.dest_port, ropen_package.body.purpose
        );

        // 1. Build a reconnect stream to the remote's RTCP listener. For a
        // bootstrap-backed tunnel this replays the nested transport;
        // for a direct tunnel it opens TCP to peer_addr:stack_port. Any
        // failure is reported back as ROpenResp(result=2) so the initiator
        // releases its wait-HelloStream slot immediately.
        let (rtcp_stream, remote_addr, local_addr) = match self
            .build_reconnect_stream(&ropen_package.body.stream_id, None)
            .await
        {
            Ok(triple) => triple,
            Err(e) => {
                self.ensure_active()?;
                warn!(
                    "ropen reject: build reconnect stream to {} failed: {}",
                    self.remote_stack.did.to_string(),
                    e
                );
                let ropen_resp_package = RTcpROpenRespPackage::new(ropen_package.seq, 2);
                let mut write_stream = self.write_stream.lock().await;
                self.ensure_active()?;
                let write_stream = Pin::new(&mut *write_stream);
                RTcpTunnelPackage::send_package(write_stream, ropen_resp_package).await?;
                return Ok(());
            }
        };

        // 2. send ropen_resp
        {
            let mut write_stream = self.write_stream.lock().await;
            self.ensure_active()?;
            let write_stream = Pin::new(&mut *write_stream);
            let ropen_resp_package = RTcpROpenRespPackage::new(ropen_package.seq, 0);
            RTcpTunnelPackage::send_package(write_stream, ropen_resp_package).await?;
        }

        let purpose = ropen_package.body.purpose.unwrap_or_default();
        let (stream_key, stream_iv) =
            self.derive_stream_secrets(&ropen_package.body.stream_id, purpose)?;
        // This side opened the reconnect stream and sent HelloStream, so it is
        // the stream-layer initiator regardless of whether the transport is a
        // direct TCP socket or a bootstrap-backed nested stream.
        let aes_stream = EncryptedStream::new(
            rtcp_stream,
            &stream_key,
            &stream_iv,
            EncryptionRole::Initiator,
        );

        debug!(
            "RTcp stream encryption initialized for ropen stream {}",
            ropen_package.body.stream_id
        );

        self.ensure_active()?;
        // The quota bounds establishments, not the lifetime of HTTP keep-alive
        // connections or datagram streams handled by the listener.
        drop(permit);
        match purpose {
            StreamPurpose::Stream => {
                self.on_stream_ropen(
                    ropen_package.body.dest_host,
                    ropen_package.body.dest_port,
                    remote_addr,
                    local_addr,
                    Box::new(aes_stream),
                )
                .await
            }
            StreamPurpose::Datagram => {
                self.on_datagram_ropen(
                    ropen_package.body.dest_host,
                    ropen_package.body.dest_port,
                    remote_addr,
                    local_addr,
                    Box::new(aes_stream),
                )
                .await
            }
        }
    }

    async fn on_stream_ropen(
        &self,
        dest_host: Option<String>,
        dest_port: u16,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        stream: Box<dyn AsyncStream>,
    ) -> Result<(), anyhow::Error> {
        self.ensure_active()?;
        self.mark_use();
        //TODO: bug?
        let end_point = TunnelEndpoint {
            device_id: self.remote_stack.did.to_string(),
            port: self.remote_stack.stack_port,
            canonical_device_id: Some(self.canonical_remote_did.read().unwrap().clone()),
            identity_trust: Some(self.identity_trust().to_string()),
            zone_relation: Some(
                zone_relation_label(self.address_resolution.options.zone_relation()).to_string(),
            ),
        };
        self.listener
            .on_new_stream(
                stream,
                dest_host,
                dest_port,
                end_point,
                remote_addr,
                local_addr,
            )
            .await?;
        Ok(())
    }

    async fn on_datagram_ropen(
        &self,
        dest_host: Option<String>,
        dest_port: u16,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
        stream: Box<dyn AsyncStream>,
    ) -> Result<(), anyhow::Error> {
        self.ensure_active()?;
        self.mark_use();
        let end_point = TunnelEndpoint {
            device_id: self.remote_stack.did.to_string(),
            port: self.remote_stack.stack_port,
            canonical_device_id: Some(self.canonical_remote_did.read().unwrap().clone()),
            identity_trust: Some(self.identity_trust().to_string()),
            zone_relation: Some(
                zone_relation_label(self.address_resolution.options.zone_relation()).to_string(),
            ),
        };
        self.listener
            .on_new_datagram(
                stream,
                dest_host,
                dest_port,
                end_point,
                remote_addr,
                local_addr,
            )
            .await?;
        Ok(())
    }

    async fn on_open(&self, open_package: RTcpOpenPackage) -> Result<(), anyhow::Error> {
        self.ensure_active()?;
        debug!(
            "RTcp tunnel open request: {:?}:{}, {:?}",
            open_package.body.dest_host, open_package.body.dest_port, open_package.body.purpose
        );

        if self.can_direct {
            self.send_open_result(open_package.seq, OPEN_RESULT_WRONG_DIRECTION)
                .await?;
            return Ok(());
        }
        let permit = match self
            .admit_inbound_stream_build(&open_package.body.stream_id)
            .await
        {
            Ok(permit) => permit,
            Err(code) => {
                let send_result = self.send_open_result(open_package.seq, code).await;
                if code == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                    self.close().await;
                }
                send_result?;
                return Ok(());
            }
        };

        // 2. Prepare wait for the new stream before send open_resp.
        let real_key = format!(
            "{}_{}",
            self.this_device.to_string(),
            open_package.body.stream_id
        );
        self.register_wait_stream(&real_key).await?;

        // 3. send open_resp with success (synchronous: keeps seq/response
        // ordering intact on the read loop).
        {
            let mut write_stream = self.write_stream.lock().await;
            if let Err(e) = self.ensure_active() {
                self.remove_wait_stream(&real_key).await;
                return Err(e.into());
            }
            let write_stream = Pin::new(&mut *write_stream);
            let open_resp_package = RTcpOpenRespPackage::new(open_package.seq, OPEN_RESULT_OK);
            RTcpTunnelPackage::send_package(write_stream, open_resp_package).await?;
        }

        // 4. Wait for the new stream in a detached task so a slow / never-
        // arriving HelloStream does not stall the tunnel read loop. The
        // permit is released once HelloStream establishes the business stream.
        let this = self.clone();
        self.spawn_runtime_task(async move {
            if let Err(e) = this.finish_open(open_package, real_key, permit).await {
                error!("RTcp on_open background task error: {}", e);
            }
        });

        Ok(())
    }

    async fn finish_open(
        &self,
        open_package: RTcpOpenPackage,
        real_key: String,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<(), anyhow::Error> {
        let stream = match self.wait_ropen_stream(&open_package.body.stream_id).await {
            Ok(s) => s,
            Err(e) => {
                // wait_ropen_stream already removes the waiting entry on
                // timeout; no further cleanup needed here.
                return Err(anyhow::format_err!(
                    "wait HelloStream for {} failed: {}",
                    real_key,
                    e
                ));
            }
        };
        self.ensure_active()?;

        let remote_addr = stream
            .peer_addr()
            .map_err(|e| anyhow::format_err!("get peer_addr error: {}", e))?;
        let local_addr = stream
            .local_addr()
            .map_err(|e| anyhow::format_err!("get local_addr error: {}", e))?;

        let purpose = open_package.body.purpose.unwrap_or_default();
        let (stream_key, stream_iv) =
            self.derive_stream_secrets(&open_package.body.stream_id, purpose)?;
        // This side received an Open and waited for the peer to connect back
        // with HelloStream, so it is the stream-layer responder.
        let aes_stream =
            EncryptedStream::new(stream, &stream_key, &stream_iv, EncryptionRole::Responder);

        debug!(
            "RTcp stream encryption initialized for open stream {}",
            open_package.body.stream_id
        );

        drop(permit);
        match purpose {
            StreamPurpose::Stream => {
                self.on_stream_ropen(
                    open_package.body.dest_host,
                    open_package.body.dest_port,
                    remote_addr,
                    local_addr,
                    Box::new(aes_stream),
                )
                .await
            }
            StreamPurpose::Datagram => {
                self.on_datagram_ropen(
                    open_package.body.dest_host,
                    open_package.body.dest_port,
                    remote_addr,
                    local_addr,
                    Box::new(aes_stream),
                )
                .await
            }
        }
    }

    pub async fn run(&self) {
        let source_info = self.remote_stack.did.to_string();
        let monitor = self.clone();
        self.spawn_runtime_task(async move { monitor.run_liveness_monitor().await });
        let mut read_stream = self.read_stream.lock().await;
        //let read_stream = self.read_stream.clone();
        loop {
            if self.is_closed() {
                info!("RTcp tunnel {} closed, exit run loop", source_info);
                break;
            }
            //等待超时 或 收到一个package
            //超时，基于last_active发送ping包,3倍超时时间后，关闭连接
            //收到一个package，处理package
            //   如果是req包，则处理逻辑后，发送resp包
            //   如果是resp包，则先找到对应的req包，然后处理逻辑

            let read_stream = Pin::new(&mut *read_stream);
            //info!("rtcp tunnel try read package from {}",self.peer_addr.to_string());

            let ret = tokio::select! {
                _ = self.close_notify.notified() => {
                    info!("RTcp tunnel {} instance {} closed, exit run loop", source_info, self.instance_id);
                    break;
                }
                ret = RTcpTunnelPackage::read_package(read_stream, false, source_info.as_str()) => ret,
            };
            //info!("rtcp tunnel read package from {} ok",source_info.as_str());
            if ret.is_err() {
                error!(
                    "Read package from tunnel error: {}, {:?}",
                    source_info,
                    ret.err().unwrap()
                );
                break;
            }

            let package = ret.unwrap();
            self.mark_rx();
            let result = self.process_package(package).await;
            if result.is_err() {
                error!(
                    "process package error: {}, {}",
                    source_info,
                    result.err().unwrap()
                );
                break;
            }
        }
        drop(read_stream);
        self.close().await;
    }

    async fn post_ropen(
        &self,
        seq: u32,
        purpose: Option<StreamPurpose>,
        dest_port: u16,
        dest_host: Option<String>,
        session_key: &str,
    ) -> Result<(), std::io::Error> {
        self.ensure_active()?;
        let ropen_package =
            RTcpROpenPackage::new(seq, session_key.to_string(), purpose, dest_port, dest_host);
        let mut write_stream = self.write_stream.lock().await;
        self.ensure_active()?;
        let write_stream = Pin::new(&mut *write_stream);
        RTcpTunnelPackage::send_package(write_stream, ropen_package)
            .await
            .map_err(|e| {
                let msg = format!("send ropen package error:{}", e);
                error!("{}", msg);
                std::io::Error::new(std::io::ErrorKind::Other, msg)
            })
    }

    async fn post_open(
        &self,
        seq: u32,
        purpose: Option<StreamPurpose>,
        dest_port: u16,
        dest_host: Option<String>,
        session_key: &str,
    ) -> Result<(), std::io::Error> {
        self.ensure_active()?;
        let ropen_package =
            RTcpOpenPackage::new(seq, session_key.to_string(), purpose, dest_port, dest_host);
        let mut write_stream = self.write_stream.lock().await;
        self.ensure_active()?;
        let write_stream = Pin::new(&mut *write_stream);
        RTcpTunnelPackage::send_package(write_stream, ropen_package)
            .await
            .map_err(|e| {
                let msg = format!("send open package error:{}", e);
                error!("{}", msg);
                std::io::Error::new(std::io::ErrorKind::Other, msg)
            })
    }

    async fn wait_ropen_stream(&self, session_key: &str) -> Result<TcpStream, std::io::Error> {
        let real_key = format!("{}_{}", self.this_device.to_string(), session_key);
        let result = self.build_helper.wait_ropen_stream(&real_key).await;
        self.pending_wait_stream_keys.lock().await.remove(&real_key);
        result
    }

    async fn register_wait_stream(&self, real_key: &str) -> Result<(), std::io::Error> {
        self.ensure_active()?;
        self.build_helper.new_wait_stream(real_key).await?;
        self.pending_wait_stream_keys
            .lock()
            .await
            .insert(real_key.to_string());
        if let Err(e) = self.ensure_active() {
            self.remove_wait_stream(real_key).await;
            return Err(e);
        }
        Ok(())
    }

    async fn remove_wait_stream(&self, real_key: &str) {
        self.pending_wait_stream_keys.lock().await.remove(real_key);
        self.build_helper.remove_wait_stream(real_key).await;
    }

    async fn request_open_stream(
        &self,
        purpose: Option<StreamPurpose>,
        dest_port: u16,
        dest_host: Option<String>,
        connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        self.mark_use();
        let deadline = tokio::time::Instant::now() + connect_timeout;
        let mut backoff_ms = 25u64;
        loop {
            self.ensure_accepts_new_streams()?;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "RTCP open stream timed out",
                ));
            }
            let result = self
                .request_open_stream_once(purpose, dest_port, dest_host.clone(), remaining)
                .await;
            let retryable = result.as_ref().err().is_some_and(|error| {
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<RtcpStreamAdmissionError>())
                    .is_some_and(|rejection| {
                        matches!(rejection.code, OPEN_RESULT_RATE_LIMITED | OPEN_RESULT_QUOTA)
                    })
            });
            if !retryable {
                return result;
            }
            // A shared SN tunnel carries many independent browser connections.
            // Keep their sockets open while the peer's bounded admission bucket
            // refills. Never replay after acceptance or extend the caller's budget.
            let delay = Duration::from_millis(backoff_ms + rand::rng().random_range(0..=25));
            debug!("RTCP peer busy; retry stream admission in {:?}", delay);
            tokio::time::sleep_until((tokio::time::Instant::now() + delay).min(deadline)).await;
            backoff_ms = (backoff_ms * 2).min(500);
        }
    }

    async fn request_open_stream_once(
        &self,
        purpose: Option<StreamPurpose>,
        dest_port: u16,
        dest_host: Option<String>,
        connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        let deadline = tokio::time::Instant::now() + connect_timeout;
        let timeout_error =
            || std::io::Error::new(ErrorKind::TimedOut, "RTCP open stream timed out");
        self.ensure_accepts_new_streams()?;
        // Tunnels carried neither by a direct TCP socket nor by a bootstrap
        // transport cannot fulfil either the Open or ROpen path (both need a
        // way to produce a fresh stream leg to the remote RTCP listener).
        // Reject up front so the peer is never asked to allocate a 30s pending
        // Open / wait-HelloStream slot.
        if self.peer_addr.is_none() && self.bootstrap.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "rtcp tunnel has neither a direct peer address nor a bootstrap transport",
            ));
        }

        let (session_key, _) = self.reserve_outbound_stream_id().await?;
        let effective_purpose = purpose.unwrap_or_default();
        let (stream_key, stream_iv) =
            self.derive_stream_secrets(&session_key, effective_purpose)?;
        let real_key = format!("{}_{}", self.this_device.to_string(), session_key);
        let seq = self.next_seq();

        debug!(
            "RTcp tunnel open stream to {}:{}, can_direct:{}",
            dest_host.clone().unwrap_or("127.0.0.1".to_string()),
            dest_port,
            self.can_direct
        );

        if self.can_direct {
            let (tx, rx) = oneshot::channel::<u32>();
            self.open_resp_waiters.lock().await.insert(seq, tx);
            if let Err(e) = self.ensure_active() {
                self.open_resp_waiters.lock().await.remove(&seq);
                return Err(e);
            }

            // Send open to remote stack to build a direct stream
            match tokio::time::timeout_at(
                deadline,
                self.post_open(seq, purpose, dest_port, dest_host, session_key.as_str()),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.open_resp_waiters.lock().await.remove(&seq);
                    return Err(e);
                }
                Err(_) => {
                    self.open_resp_waiters.lock().await.remove(&seq);
                    // send_package uses write_all; cancellation may leave a
                    // partial control frame, so this tunnel cannot be reused.
                    self.mark_closed();
                    return Err(timeout_error());
                }
            }

            // Wait for OpenResp with the result code. Fail fast on a
            // non-zero code so we don't optimistically connect + send a
            // HelloStream that the peer has already refused (which would
            // show up on the peer as a "late or unknown HelloStream").
            let wait_result = tokio::time::timeout_at(deadline, rx).await;
            let result_code = match wait_result {
                Ok(Ok(code)) => code,
                Ok(Err(_)) => {
                    // Sender dropped — tunnel dropped the waiter.
                    self.open_resp_waiters.lock().await.remove(&seq);
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "tunnel dropped open resp waiter",
                    ));
                }
                Err(_) => {
                    self.open_resp_waiters.lock().await.remove(&seq);
                    error!(
                        "Timeout: open stream {} was not found within the time limit.",
                        real_key.as_str()
                    );
                    return Err(timeout_error());
                }
            };

            if result_code != 0 {
                warn!(
                    "RTcp open stream {} rejected by peer, result={}",
                    real_key.as_str(),
                    result_code
                );
                return Err(if result_code == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                    std::io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "peer exhausted RTCP stream ID key epoch; reconnect required",
                    )
                } else {
                    stream_admission_error("open stream", result_code)
                });
            }

            // Build a fresh stream leg to the remote RTCP listener. Direct
            // tunnels open TCP to peer_addr; bootstrap-backed tunnels replay
            // the nested transport via the tunnel framework.
            let reconnect = if self.bootstrap.is_some() {
                // Let the nested manager own its connect timeout so it can
                // record the failure before this attempt returns.
                self.build_reconnect_stream(session_key.as_str(), Some(deadline))
                    .await
            } else {
                tokio::time::timeout_at(
                    deadline,
                    self.build_reconnect_stream(session_key.as_str(), Some(deadline)),
                )
                .await
                .map_err(|_| timeout_error())?
            };
            let (stream, _remote_addr, _local_addr) = reconnect.map_err(|e| {
                error!(
                    "RTcp tunnel open stream to {} error: {}",
                    self.remote_stack.did.to_string(),
                    e
                );
                e
            })?;

            // Direct-open path: this side opened the reconnect stream and sent
            // HelloStream, so it is the stream-layer initiator. The transport
            // can be a direct TCP socket or a bootstrap-backed nested stream.
            let aes_stream: EncryptedStream<Box<dyn AsyncStream>> =
                EncryptedStream::new(stream, &stream_key, &stream_iv, EncryptionRole::Initiator);

            debug!(
                "RTcp tunnel open stream to {} ok",
                self.remote_stack.did.to_string()
            );

            Ok(Box::new(aes_stream))
        } else {
            //send ropen to remote stack

            // Register the ROpenResp waiter BEFORE posting so a fast peer
            // reply can never lose the race. A non-zero result lets us bail
            // out of the wait_ropen_stream slot immediately instead of
            // burning the full 30s STREAM_WAIT_TIMEOUT.
            let (resp_tx, resp_rx) = oneshot::channel::<u32>();
            self.ropen_resp_waiters.lock().await.insert(seq, resp_tx);

            if let Err(e) = self.register_wait_stream(&real_key).await {
                self.ropen_resp_waiters.lock().await.remove(&seq);
                return Err(e);
            }

            //info!("insert session_key {} to wait ropen stream map",real_key.as_str());
            match tokio::time::timeout_at(
                deadline,
                self.post_ropen(seq, purpose, dest_port, dest_host, session_key.as_str()),
            )
            .await
            {
                Ok(Ok(())) => {}
                result => {
                    // No completed open can use this waiter or HelloStream slot.
                    self.ropen_resp_waiters.lock().await.remove(&seq);
                    self.remove_wait_stream(&real_key).await;
                    return Err(match result {
                        Ok(Err(e)) => e,
                        Err(_) => {
                            // A cancelled write may have left a partial frame.
                            self.mark_closed();
                            timeout_error()
                        }
                        Ok(Ok(())) => unreachable!(),
                    });
                }
            }

            // Race the HelloStream wait against ROpenResp. Either:
            //  - HelloStream arrives -> success path.
            //  - ROpenResp(0) arrives first -> peer accepted, fall through
            //    and keep waiting for HelloStream.
            //  - ROpenResp(non-zero) arrives -> peer rejected, abort now.
            // (wait_ropen_stream reclaims its own slot on timeout internally.)
            let stream_result = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                res = self.wait_ropen_stream(&session_key.as_str()) => {
                    self.ropen_resp_waiters.lock().await.remove(&seq);
                    res
                }
                resp = resp_rx => {
                    match resp {
                        Ok(0) => {
                            // Accepted; HelloStream is en route.
                            self.wait_ropen_stream(&session_key.as_str()).await
                        }
                        Ok(code) => {
                            warn!(
                                "RTcp ropen stream {} rejected by peer, result={}",
                                real_key.as_str(),
                                code
                            );
                            self.remove_wait_stream(&real_key).await;
                            return Err(if code == OPEN_RESULT_KEY_EPOCH_EXHAUSTED {
                                std::io::Error::new(
                                    ErrorKind::ConnectionAborted,
                                    "peer exhausted RTCP stream ID key epoch; reconnect required",
                                )
                            } else {
                                stream_admission_error("ropen", code)
                            });
                        }
                        Err(_) => {
                            // Tunnel dropped the waiter (likely tunnel closed).
                            self.remove_wait_stream(&real_key).await;
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                "tunnel dropped ropen resp waiter",
                            ));
                        }
                    }
                }
                }
            })
            .await;
            let stream = match stream_result {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    self.ropen_resp_waiters.lock().await.remove(&seq);
                    self.remove_wait_stream(&real_key).await;
                    return Err(timeout_error());
                }
            };
            self.ensure_active()?;
            // ROpen path: this side sent ROpen and the peer connected back
            // with HelloStream, so it is the stream-layer responder.
            let aes_stream: EncryptedStream<TcpStream> =
                EncryptedStream::new(stream, &stream_key, &stream_iv, EncryptionRole::Responder);
            //info!("wait ropen stream ok,return aes stream: aes_key:{},nonce_bytes:{}",hex::encode(self.get_key()),hex::encode(random_bytes));
            Ok(Box::new(aes_stream))
        }
    }
}

#[async_trait]
impl Tunnel for RTcpTunnel {
    async fn ping(&self) -> Result<(), std::io::Error> {
        self.ensure_active()?;
        let timestamp = buckyos_get_unix_timestamp();
        let ping_package = RTcpPingPackage::new(0, timestamp);
        let mut write_stream = self.write_stream.lock().await;
        self.ensure_active()?;
        let write_stream = Pin::new(&mut *write_stream);
        RTcpTunnelPackage::send_package(write_stream, ping_package)
            .await
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    format!("send rtcp ping failed: {}", e),
                )
            })
    }

    async fn open_stream_by_dest_with_timeout(
        &self,
        dest_port: u16,
        dest_host: Option<String>,
        connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        self.request_open_stream(
            Some(StreamPurpose::Stream),
            dest_port,
            dest_host,
            connect_timeout,
        )
        .await
    }

    async fn open_stream_with_timeout(
        &self,
        stream_id: &str,
        connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        //TODO: support stream_id is a tunnel url like rtcp://sn.buckyos.ai/google.com:443/
        let real_stream_id = percent_decode_str(stream_id.trim_start_matches('/')).decode_utf8();
        if real_stream_id.is_ok() {
            let real_stream_id = real_stream_id.unwrap();
            if has_scheme(real_stream_id.as_ref()) {
                let stream_url = Url::parse(&real_stream_id);
                if stream_url.is_ok() {
                    debug!("will request open stream by url: {}", real_stream_id);
                    return self
                        .open_stream_by_dest_with_timeout(
                            0,
                            Some(real_stream_id.to_string()),
                            connect_timeout,
                        )
                        .await;
                }
            }
        }
        debug!("will rquest open stream by dest: {}", stream_id);
        let (dest_host, dest_port) = get_dest_info_from_url_path(stream_id)?;
        self.open_stream_by_dest_with_timeout(dest_port, dest_host, connect_timeout)
            .await
    }

    async fn create_datagram_client_by_dest_with_timeout(
        &self,
        dest_port: u16,
        dest_host: Option<String>,
        connect_timeout: Duration,
    ) -> Result<Box<dyn DatagramClientBox>, std::io::Error> {
        //todo 是否可以支持配置成udp session,而不是强制使用tcp stream
        let stream = self
            .request_open_stream(
                Some(StreamPurpose::Datagram),
                dest_port,
                dest_host,
                connect_timeout,
            )
            .await?;
        let client = RTcpTunnelDatagramClient::new_with_limit(stream, self.max_datagram_bytes);
        Ok(Box::new(client) as Box<dyn DatagramClientBox>)
    }

    async fn create_datagram_client_with_timeout(
        &self,
        session_id: &str,
        connect_timeout: Duration,
    ) -> Result<Box<dyn DatagramClientBox>, std::io::Error> {
        let real_stream_id = percent_decode_str(session_id.trim_start_matches('/')).decode_utf8();
        if real_stream_id.is_ok() {
            let real_stream_id = real_stream_id.unwrap();
            if has_scheme(real_stream_id.as_ref()) {
                let stream_url = Url::parse(&real_stream_id);
                if stream_url.is_ok() {
                    debug!("will request open stream by url: {}", real_stream_id);
                    return self
                        .create_datagram_client_by_dest_with_timeout(
                            0,
                            Some(real_stream_id.to_string()),
                            connect_timeout,
                        )
                        .await;
                }
            }
        }
        let (dest_host, dest_port) = get_dest_info_from_url_path(session_id)?;
        self.create_datagram_client_by_dest_with_timeout(dest_port, dest_host, connect_timeout)
            .await
    }
}

impl RTcpTunnel {
    // RTT-aware ping. Sends a Ping with a fresh seq and waits for the
    // matching Pong on a per-seq oneshot. Distinct from `Tunnel::ping`,
    // which only flushes a control packet without measuring response.
    pub(crate) async fn ping_rtt(&self, timeout_dur: Duration) -> Result<Duration, std::io::Error> {
        self.mark_use();
        self.ping_rtt_inner(timeout_dur).await
    }

    async fn ping_rtt_inner(&self, timeout_dur: Duration) -> Result<Duration, std::io::Error> {
        if self.is_closed() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "rtcp tunnel closed",
            ));
        }
        // The classic ping path uses seq 0; pick a non-zero seq here so
        // a stray Pong from `ping()` cannot satisfy our waiter.
        let mut seq = self.next_seq();
        if seq == 0 {
            seq = self.next_seq();
        }

        let (tx, rx) = oneshot::channel::<()>();
        self.pong_waiters.lock().await.insert(seq, tx);
        if let Err(e) = self.ensure_active() {
            self.pong_waiters.lock().await.remove(&seq);
            return Err(e);
        }

        let timestamp = buckyos_get_unix_timestamp();
        let ping_package = RTcpPingPackage::new(seq, timestamp);
        let send_result = {
            let mut write_stream = self.write_stream.lock().await;
            if let Err(e) = self.ensure_active() {
                self.pong_waiters.lock().await.remove(&seq);
                return Err(e);
            }
            let write_stream = Pin::new(&mut *write_stream);
            RTcpTunnelPackage::send_package(write_stream, ping_package).await
        };
        if let Err(e) = send_result {
            self.pong_waiters.lock().await.remove(&seq);
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("send ping failed: {}", e),
            ));
        }

        let started = std::time::Instant::now();
        match timeout(timeout_dur, rx).await {
            Ok(Ok(())) => Ok(started.elapsed()),
            Ok(Err(_)) => {
                self.pong_waiters.lock().await.remove(&seq);
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "tunnel dropped pong waiter",
                ))
            }
            Err(_) => {
                self.pong_waiters.lock().await.remove(&seq);
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "rtcp ping timeout",
                ))
            }
        }
    }
}

#[async_trait::async_trait]
pub trait RTcpListener: 'static + Send + Sync {
    async fn on_new_tunnel(
        &self,
        _endpoint: TunnelEndpoint,
        _source_addr: SocketAddr,
        _source_device_info: Option<RTcpSourceDeviceInfo>,
    ) -> TunnelResult<()> {
        Ok(())
    }

    async fn on_new_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        dest_host: Option<String>,
        dest_port: u16,
        endpoint: TunnelEndpoint,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> TunnelResult<()>;
    async fn on_new_datagram(
        &self,
        stream: Box<dyn AsyncStream>,
        dest_host: Option<String>,
        dest_port: u16,
        endpoint: TunnelEndpoint,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> TunnelResult<()>;
}
pub type RTcpListenerRef = Arc<dyn RTcpListener>;

#[derive(Clone)]
struct RTcpTunnelMap {
    tunnel_map: Arc<Mutex<RTcpTunnelMapState>>,
    // Serializes the verified-cache CAS result with publication into the
    // primary/secondary indexes.  Without this guard, old A could receive
    // Inserted, pause before indexing, let new B commit + scan, then resume
    // and publish itself after B's scan.  The map mutex is never held during
    // the cache write, and this guard is dropped before transport shutdown.
    authenticated_commit_lock: Arc<Mutex<()>>,
    // Terminal authority decisions and authenticated publication use the same
    // commit lock, closing the gap where a tunnel could be published after a
    // negative scan but before the Negative state became visible.
    authority_confirmations: Arc<Mutex<HashMap<String, AuthorityConfirmationState>>>,
    authority_state_generation: Arc<AtomicU64>,
}

#[derive(Default)]
struct RTcpTunnelMapState {
    lifecycle: RTcpLifecycle,
    tunnels: HashMap<String, RTcpTunnel>,
    verified_by_logical_did: HashMap<String, HashMap<u64, VerifiedTunnelIndexEntry>>,
    // Every instance currently holding a logical-name binding. Inbound
    // instances with a committed verified document and outbound instances
    // created for a named target both appear here; only the former also carry
    // a revision entry in verified_by_logical_did.
    binding_by_instance: HashMap<u64, InstanceNameBinding>,
    // Reverse uniqueness index for the one-to-one model: at any moment a
    // canonical DEV DID belongs to at most one verified logical name.
    // Addressing the same device directly by its did:dev is not a second
    // logical name and never appears here.
    binding_by_canonical_dev: HashMap<String, CanonicalDevBinding>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum RTcpLifecycle {
    #[default]
    Running,
    Stopping,
    Stopped,
}

#[derive(Clone)]
struct VerifiedTunnelIndexEntry {
    instance_id: u64,
    canonical_key: String,
    document_revision: DocRevision,
    tunnel: RTcpTunnel,
}

#[derive(Clone)]
struct InstanceNameBinding {
    logical_did: String,
    canonical_dev_did: String,
    canonical_key: String,
    tunnel: RTcpTunnel,
}

struct CanonicalDevBinding {
    logical_did: String,
    instances: HashSet<u64>,
}

struct InboundTunnelRegistration {
    accepted: bool,
    rejection_reason: Option<String>,
    replaced: Option<RTcpTunnel>,
    superseded: Vec<RTcpTunnel>,
    rejected: Option<RTcpTunnel>,
}

impl InboundTunnelRegistration {
    fn mark_tunnels_closed(&self) {
        if let Some(rejected) = self.rejected.as_ref() {
            rejected.mark_closed();
        }
        if let Some(replaced) = self.replaced.as_ref() {
            replaced.mark_closed();
        }
        for superseded in &self.superseded {
            superseded.mark_closed();
        }
    }
}

// Map publication precedes the final encrypted TunnelResult. If the handshake
// future is cancelled or the send fails in that narrow interval, Drop removes
// and closes the published candidate so create_tunnel can never observe a
// server-side entry whose acceptance was not delivered.
struct PublishedInboundGuard {
    tunnel_map: RTcpTunnelMap,
    cleanup_tasks: Arc<RTcpCleanupTasks>,
    tunnel_key: String,
    tunnel: RTcpTunnel,
    registration: Option<InboundTunnelRegistration>,
}

impl PublishedInboundGuard {
    fn new(
        tunnel_map: RTcpTunnelMap,
        cleanup_tasks: Arc<RTcpCleanupTasks>,
        tunnel_key: String,
        tunnel: RTcpTunnel,
        registration: InboundTunnelRegistration,
    ) -> Self {
        Self {
            tunnel_map,
            cleanup_tasks,
            tunnel_key,
            tunnel,
            registration: Some(registration),
        }
    }

    fn disarm(mut self) -> InboundTunnelRegistration {
        self.registration
            .take()
            .expect("published inbound guard must own a registration")
    }
}

impl Drop for PublishedInboundGuard {
    fn drop(&mut self) {
        let Some(registration) = self.registration.take() else {
            return;
        };
        let accepted = registration.accepted;
        let tunnel_map = self.tunnel_map.clone();
        let cleanup_tasks = self.cleanup_tasks.clone();
        let tunnel_key = self.tunnel_key.clone();
        let tunnel = self.tunnel.clone();
        tunnel.mark_closed();
        registration.mark_tunnels_closed();
        let cleanup_registered =
            cleanup_tasks.spawn("rolling back cancelled inbound publication", async move {
                tunnel_map.remove_if_current(&tunnel_key, &tunnel).await;
                RTcpTunnelMap::finish_authenticated_registration(registration).await;
                if accepted {
                    tunnel.close().await;
                }
            });
        if !cleanup_registered {
            error!(
                "published inbound cleanup reached a closed cleanup set; shutdown ordering is broken"
            );
        }
    }
}

// A named outbound target's verified resolution snapshot, used to arbitrate
// the one-to-one logical-name binding. Direct did:dev targets and zone
// (ZoneDocument) targets never produce one: a zone delegating to its gateway
// device is zone addressing, not a second device name.
#[derive(Clone, Debug)]
struct OutboundNameBinding {
    logical_did: String,
    canonical_dev_did: String,
}

enum OutboundRegisterError {
    // First-wins race: another creator registered this key; reuse its tunnel.
    Existing(RTcpTunnel),
    // One-to-one arbitration: the canonical DEV DID is bound to another
    // verified logical name. The new tunnel must be closed, not registered.
    BindingConflict(String),
    // The RTcp lifecycle has crossed its shutdown linearization point.
    Stopped,
    // A prior authority decision denied this logical identity. Outbound
    // publication shares the same final gate as authenticated inbound.
    AuthorityNegative(String),
}

const RTCP_STOPPED_REASON: &str = "RTCP stack is stopping or stopped";

// Why `acquire_outbound` refused to hand out (or wait for) a tunnel.
#[derive(Debug)]
enum OutboundAcquireError {
    // The RTcp lifecycle has crossed its shutdown linearization point.
    Stopped,
    // A prior authority decision denied this logical identity.
    AuthorityNegative(String),
    // The canonical DEV DID is bound to another verified logical name.
    BindingConflict(String),
}

impl std::fmt::Display for OutboundAcquireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => f.write_str(RTCP_STOPPED_REASON),
            Self::AuthorityNegative(reason) | Self::BindingConflict(reason) => f.write_str(reason),
        }
    }
}

impl RTcpTunnelMapState {
    fn remove_instance_binding(&mut self, instance_id: u64) -> bool {
        let Some(binding) = self.binding_by_instance.remove(&instance_id) else {
            return false;
        };
        let remove_logical_bucket =
            if let Some(entries) = self.verified_by_logical_did.get_mut(&binding.logical_did) {
                entries.remove(&instance_id);
                entries.is_empty()
            } else {
                false
            };
        if remove_logical_bucket {
            self.verified_by_logical_did.remove(&binding.logical_did);
        }
        let remove_reverse = if let Some(reverse) = self
            .binding_by_canonical_dev
            .get_mut(&binding.canonical_dev_did)
        {
            reverse.instances.remove(&instance_id);
            reverse.instances.is_empty()
        } else {
            false
        };
        if remove_reverse {
            self.binding_by_canonical_dev
                .remove(&binding.canonical_dev_did);
        }
        true
    }

    // Register both binding directions for an instance. The caller must have
    // arbitrated with conflicting_logical_binding() in the same critical
    // section; an existing binding here is therefore for the same name.
    fn record_instance_binding(
        &mut self,
        tunnel: &RTcpTunnel,
        logical_did: &str,
        canonical_dev_did: &str,
        canonical_key: &str,
    ) {
        self.binding_by_instance.insert(
            tunnel.instance_id(),
            InstanceNameBinding {
                logical_did: logical_did.to_string(),
                canonical_dev_did: canonical_dev_did.to_string(),
                canonical_key: canonical_key.to_string(),
                tunnel: tunnel.clone(),
            },
        );
        self.binding_by_canonical_dev
            .entry(canonical_dev_did.to_string())
            .or_insert_with(|| CanonicalDevBinding {
                logical_did: logical_did.to_string(),
                instances: HashSet::new(),
            })
            .instances
            .insert(tunnel.instance_id());
    }

    // One-to-one arbitration: returns the logical name a live binding already
    // reserves this canonical DEV DID for, when that name differs from the
    // candidate. A binding whose instances are all closed no longer defends
    // its name and is pruned here so delayed run-loop cleanup cannot block a
    // legitimate new binding.
    fn conflicting_logical_binding(
        &mut self,
        logical_did: &str,
        canonical_dev_did: &str,
    ) -> Option<String> {
        let binding = self.binding_by_canonical_dev.get(canonical_dev_did)?;
        if binding.logical_did == logical_did {
            return None;
        }
        let bound_logical = binding.logical_did.clone();
        let has_live_instance = binding.instances.iter().any(|instance_id| {
            self.binding_by_instance
                .get(instance_id)
                .map(|entry| !entry.tunnel.is_closed())
                .unwrap_or(false)
        });
        if has_live_instance {
            return Some(bound_logical);
        }
        let stale: Vec<u64> = binding.instances.iter().copied().collect();
        for instance_id in stale {
            self.remove_instance_binding(instance_id);
        }
        None
    }

    fn remove_primary_if_instance(&mut self, tunnel_key: &str, instance_id: u64) -> bool {
        let is_current = self
            .tunnels
            .get(tunnel_key)
            .map(|current| current.instance_id() == instance_id)
            .unwrap_or(false);
        if is_current {
            self.tunnels.remove(tunnel_key);
        }
        is_current
    }
}

// DocRevision deliberately exposes no total ordering: iat orders
// revisions, while the content hash distinguishes identity from a same-iat
// conflict.  "Strictly older" therefore follows name-client's own documented
// semantics and never uses the hash as a tie-breaker.
fn document_revision_is_strictly_older(
    candidate: &DocRevision,
    current: &DocRevision,
) -> bool {
    candidate.iat < current.iat
}

impl RTcpTunnelMap {
    pub fn new() -> Self {
        RTcpTunnelMap {
            tunnel_map: Arc::new(Mutex::new(RTcpTunnelMapState::default())),
            authenticated_commit_lock: Arc::new(Mutex::new(())),
            authority_confirmations: Arc::new(Mutex::new(HashMap::new())),
            authority_state_generation: Arc::new(AtomicU64::new(1)),
        }
    }

    async fn begin_authority_confirmation(
        &self,
        logical_did: &str,
        document_revision: &DocRevision,
        now: u64,
        max_age: Option<u64>,
    ) -> Option<AuthorityConfirmationTicket> {
        let mut states = self.authority_confirmations.lock().await;
        let should_start = match states.get(logical_did) {
            None => true,
            Some(AuthorityConfirmationState::InFlight(_))
            | Some(AuthorityConfirmationState::Negative(_)) => false,
            Some(AuthorityConfirmationState::Confirmed {
                completed_at,
                document_revision: confirmed_revision,
            })
            | Some(AuthorityConfirmationState::Unavailable {
                completed_at,
                document_revision: confirmed_revision,
            }) => {
                confirmed_revision != document_revision
                    || max_age
                        .map(|age| now.saturating_sub(*completed_at) >= age)
                        .unwrap_or(false)
            }
        };
        if !should_start {
            return None;
        }

        let ticket = AuthorityConfirmationTicket {
            generation: self
                .authority_state_generation
                .fetch_add(1, Ordering::Relaxed),
            document_revision: document_revision.clone(),
        };
        states.insert(
            logical_did.to_string(),
            AuthorityConfirmationState::InFlight(ticket.clone()),
        );
        Some(ticket)
    }

    async fn authority_negative_snapshot(
        &self,
        logical_did: &str,
    ) -> Option<AuthorityNegativeState> {
        match self.authority_confirmations.lock().await.get(logical_did) {
            Some(AuthorityConfirmationState::Negative(negative)) => Some(negative.clone()),
            _ => None,
        }
    }

    async fn authority_confirmed_revision(
        &self,
        logical_did: &str,
        document_revision: &DocRevision,
    ) -> bool {
        matches!(
            self.authority_confirmations.lock().await.get(logical_did),
            Some(AuthorityConfirmationState::Confirmed {
                document_revision: confirmed_revision,
                ..
            }) if confirmed_revision == document_revision
        )
    }

    async fn clear_authority_negative_if_current(
        &self,
        logical_did: &str,
        negative_generation: u64,
        document_revision: &DocRevision,
        completed_at: u64,
    ) -> bool {
        let _commit_guard = self.authenticated_commit_lock.lock().await;
        let mut states = self.authority_confirmations.lock().await;
        let can_clear = match states.get(logical_did) {
            Some(AuthorityConfirmationState::Negative(negative)) => {
                negative.generation == negative_generation
            }
            Some(AuthorityConfirmationState::Confirmed {
                document_revision: confirmed_revision,
                ..
            }) => return confirmed_revision == document_revision,
            _ => false,
        };
        if !can_clear {
            return false;
        }
        states.insert(
            logical_did.to_string(),
            AuthorityConfirmationState::Confirmed {
                completed_at,
                document_revision: document_revision.clone(),
            },
        );
        info!(
            "RTCP authority Negative recovered for {} with Current revision {:?}",
            logical_did, document_revision
        );
        true
    }

    async fn complete_authority_unavailable_if_current(
        &self,
        logical_did: &str,
        ticket: &AuthorityConfirmationTicket,
        completed_at: u64,
    ) {
        let mut states = self.authority_confirmations.lock().await;
        if matches!(
            states.get(logical_did),
            Some(AuthorityConfirmationState::InFlight(current)) if current == ticket
        ) {
            states.insert(
                logical_did.to_string(),
                AuthorityConfirmationState::Unavailable {
                    completed_at,
                    document_revision: ticket.document_revision.clone(),
                },
            );
        }
    }

    async fn complete_authority_confirmed_if_current(
        &self,
        logical_did: &str,
        ticket: &AuthorityConfirmationTicket,
        completed_at: u64,
    ) -> usize {
        let _commit_guard = self.authenticated_commit_lock.lock().await;
        let mut states = self.authority_confirmations.lock().await;
        if !matches!(
            states.get(logical_did),
            Some(AuthorityConfirmationState::InFlight(current)) if current == ticket
        ) {
            return 0;
        }
        states.insert(
            logical_did.to_string(),
            AuthorityConfirmationState::Confirmed {
                completed_at,
                document_revision: ticket.document_revision.clone(),
            },
        );
        drop(states);
        self.upgrade_verified_identity_revision_trust(
            logical_did,
            &ticket.document_revision,
            RtcpIdentityTrust::MethodAuthorityCurrent,
        )
        .await
    }

    pub async fn get_tunnel(&self, tunnel_key: &str) -> Option<RTcpTunnel> {
        let all_tunnel = self.tunnel_map.lock().await;
        all_tunnel.tunnels.get(tunnel_key).cloned()
    }

    async fn ensure_running(&self) -> TunnelResult<()> {
        if self.tunnel_map.lock().await.lifecycle == RTcpLifecycle::Running {
            Ok(())
        } else {
            Err(TunnelError::InvalidState(RTCP_STOPPED_REASON.to_string()))
        }
    }

    async fn is_running(&self) -> bool {
        self.tunnel_map.lock().await.lifecycle == RTcpLifecycle::Running
    }

    /// Establish the shutdown linearization point and detach every tunnel in
    /// the same map critical section. A registration is therefore either
    /// published before this transition and included here, or rejected after
    /// it; no tunnel can be published behind the drain.
    async fn begin_shutdown(&self) -> Vec<RTcpTunnel> {
        let mut all_tunnel = self.tunnel_map.lock().await;
        if all_tunnel.lifecycle == RTcpLifecycle::Running {
            all_tunnel.lifecycle = RTcpLifecycle::Stopping;
        }
        let tunnels = all_tunnel
            .tunnels
            .drain()
            .map(|(_, tunnel)| tunnel)
            .collect::<Vec<_>>();
        for tunnel in &tunnels {
            tunnel.mark_closed();
        }
        all_tunnel.verified_by_logical_did.clear();
        all_tunnel.binding_by_instance.clear();
        all_tunnel.binding_by_canonical_dev.clear();
        tunnels
    }

    async fn close_detached(tunnels: Vec<RTcpTunnel>, reason: &str) -> usize {
        Self::close_detached_with_timeout(tunnels, reason, RTCP_TUNNEL_CLOSE_TIMEOUT).await
    }

    async fn close_detached_with_timeout(
        tunnels: Vec<RTcpTunnel>,
        reason: &str,
        close_timeout: Duration,
    ) -> usize {
        let count = tunnels.len();
        let mut close_futures = FuturesUnordered::new();
        for tunnel in tunnels {
            debug!(
                "close RTCP tunnel {} instance {} after {}",
                tunnel.remote_stack.did.to_string(),
                tunnel.instance_id(),
                reason
            );
            close_futures.push(async move {
                tunnel.close().await;
            });
        }

        if timeout(close_timeout, async {
            while close_futures.next().await.is_some() {}
        })
        .await
        .is_err()
        {
            warn!(
                "timed out after {:?}: {} of {} detached RTCP tunnel closes did not finish after {}",
                close_timeout,
                close_futures.len(),
                count,
                reason
            );
        }
        count
    }

    async fn finish_shutdown(&self) {
        let mut all_tunnel = self.tunnel_map.lock().await;
        debug_assert!(all_tunnel.tunnels.is_empty());
        all_tunnel.lifecycle = RTcpLifecycle::Stopped;
    }

    // Outbound reuse with one-to-one arbitration: before reusing (or deciding
    // to build) a canonical tunnel for a named target, verify the canonical
    // DEV DID is not already bound to a different verified logical name. A
    // successful named reuse records the binding on the reused instance so a
    // later second name cannot silently share the tunnel either.
    pub async fn acquire_outbound(
        &self,
        tunnel_key: &str,
        binding: Option<&OutboundNameBinding>,
    ) -> Result<Option<RTcpTunnel>, OutboundAcquireError> {
        let _commit_guard = if binding.is_some() {
            Some(self.authenticated_commit_lock.lock().await)
        } else {
            None
        };
        if let Some(binding) = binding {
            if let Some(negative) = self.authority_negative_snapshot(&binding.logical_did).await {
                return Err(OutboundAcquireError::AuthorityNegative(format!(
                    "authority Negative rejects logical identity {}: {}",
                    binding.logical_did, negative.reason
                )));
            }
        }
        let mut all_tunnel = self.tunnel_map.lock().await;
        if all_tunnel.lifecycle != RTcpLifecycle::Running {
            return Err(OutboundAcquireError::Stopped);
        }
        if let Some(binding) = binding {
            if let Some(bound_logical) = all_tunnel
                .conflicting_logical_binding(&binding.logical_did, &binding.canonical_dev_did)
            {
                return Err(OutboundAcquireError::BindingConflict(
                    Self::binding_conflict_message(
                        &binding.logical_did,
                        &binding.canonical_dev_did,
                        &bound_logical,
                    ),
                ));
            }
        }
        let Some(existing) = all_tunnel.tunnels.get(tunnel_key).cloned() else {
            return Ok(None);
        };
        if existing.is_closed() {
            all_tunnel.remove_primary_if_instance(tunnel_key, existing.instance_id());
            all_tunnel.remove_instance_binding(existing.instance_id());
            return Ok(None);
        }
        if let Some(binding) = binding {
            all_tunnel.record_instance_binding(
                &existing,
                &binding.logical_did,
                &binding.canonical_dev_did,
                tunnel_key,
            );
        }
        Ok(Some(existing))
    }

    // Rejection-only pre-check used before the expensive handshake steps.
    // The authoritative arbitration runs again inside the commit sequence
    // (replace_authenticated_inbound); this early answer can only reject a
    // handshake, never admit one.
    pub async fn find_conflicting_binding(
        &self,
        logical_did: &str,
        canonical_dev_did: &str,
    ) -> Option<String> {
        self.tunnel_map
            .lock()
            .await
            .conflicting_logical_binding(logical_did, canonical_dev_did)
    }

    fn binding_conflict_message(
        logical_did: &str,
        canonical_dev_did: &str,
        bound_logical: &str,
    ) -> String {
        format!(
            "canonical device {} is already bound to verified logical name {}; \
             one-to-one binding rejects logical name {}",
            canonical_dev_did, bound_logical, logical_did
        )
    }

    // Outbound creators retain first-wins semantics: concurrent local dials
    // reuse whichever tunnel registered first and close their extra tunnel.
    // A named creator additionally re-arbitrates the one-to-one binding under
    // the map lock; losing that arbitration rejects the new tunnel outright
    // instead of reusing a tunnel that belongs to another logical name.
    pub async fn register_outbound_if_absent(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        binding: Option<&OutboundNameBinding>,
    ) -> Result<(), OutboundRegisterError> {
        let _commit_guard = if binding.is_some() {
            Some(self.authenticated_commit_lock.lock().await)
        } else {
            None
        };
        if let Some(binding) = binding {
            if let Some(negative) = self.authority_negative_snapshot(&binding.logical_did).await {
                return Err(OutboundRegisterError::AuthorityNegative(format!(
                    "authority Negative rejects logical identity {}: {}",
                    binding.logical_did, negative.reason
                )));
            }
        }
        let mut all_tunnel = self.tunnel_map.lock().await;
        if all_tunnel.lifecycle != RTcpLifecycle::Running {
            tunnel.mark_closed();
            return Err(OutboundRegisterError::Stopped);
        }
        if let Some(binding) = binding {
            if let Some(bound_logical) = all_tunnel
                .conflicting_logical_binding(&binding.logical_did, &binding.canonical_dev_did)
            {
                return Err(OutboundRegisterError::BindingConflict(
                    Self::binding_conflict_message(
                        &binding.logical_did,
                        &binding.canonical_dev_did,
                        &bound_logical,
                    ),
                ));
            }
        }
        if let Some(existing) = all_tunnel.tunnels.get(tunnel_key).cloned() {
            if !existing.is_closed() {
                if let Some(binding) = binding {
                    all_tunnel.record_instance_binding(
                        &existing,
                        &binding.logical_did,
                        &binding.canonical_dev_did,
                        tunnel_key,
                    );
                }
                return Err(OutboundRegisterError::Existing(existing));
            }
            debug!(
                "replace closed outbound RTcp tunnel {} instance {} with instance {}",
                tunnel_key,
                existing.instance_id(),
                tunnel.instance_id()
            );
            all_tunnel.remove_instance_binding(existing.instance_id());
        }
        info!(
            "register outbound RTcp tunnel {} instance {}",
            tunnel_key,
            tunnel.instance_id()
        );
        if let Some(binding) = binding {
            all_tunnel.record_instance_binding(
                &tunnel,
                &binding.logical_did,
                &binding.canonical_dev_did,
                tunnel_key,
            );
        }
        all_tunnel.tunnels.insert(tunnel_key.to_owned(), tunnel);
        Ok(())
    }

    // Authenticated inbound tunnels use first-accepted-wins while the indexed
    // instance is live. This keeps the responder's admission decision aligned
    // with the initiator's final TunnelResult. A closed indexed instance may be
    // replaced in the same critical section.
    pub async fn replace_authenticated_inbound(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        verified_identity: Option<VerifiedTunnelIdentity>,
    ) -> InboundTunnelRegistration {
        let mut all_tunnel = self.tunnel_map.lock().await;
        if all_tunnel.lifecycle != RTcpLifecycle::Running {
            tunnel.mark_closed();
            return InboundTunnelRegistration {
                accepted: false,
                rejection_reason: Some(RTCP_STOPPED_REASON.to_string()),
                replaced: None,
                superseded: Vec::new(),
                rejected: Some(tunnel),
            };
        }
        if tunnel.is_closed() {
            // A delayed handshake-completion callback may race with an
            // authority/supersession kick.  It must not republish the closed
            // instance or scan and kick unrelated tunnels.
            all_tunnel.remove_primary_if_instance(tunnel_key, tunnel.instance_id());
            all_tunnel.remove_instance_binding(tunnel.instance_id());
            return InboundTunnelRegistration {
                accepted: false,
                rejection_reason: Some("candidate tunnel is already closed".to_string()),
                replaced: None,
                superseded: Vec::new(),
                rejected: Some(tunnel),
            };
        }

        if let Some(identity) = verified_identity.as_ref() {
            // One-to-one gate 1: the canonical DEV DID must not be bound to a
            // different live verified logical name. A conflicting connection
            // is rejected before the primary insert so it can never replace
            // the legitimate binding's tunnel.
            if let Some(bound_logical) = all_tunnel
                .conflicting_logical_binding(&identity.logical_did, &identity.canonical_dev_did)
            {
                warn!(
                    "reject authenticated inbound RTcp tunnel {} instance {}: {}",
                    tunnel_key,
                    tunnel.instance_id(),
                    Self::binding_conflict_message(
                        &identity.logical_did,
                        &identity.canonical_dev_did,
                        &bound_logical,
                    )
                );
                return InboundTunnelRegistration {
                    accepted: false,
                    rejection_reason: Some(Self::binding_conflict_message(
                        &identity.logical_did,
                        &identity.canonical_dev_did,
                        &bound_logical,
                    )),
                    replaced: None,
                    superseded: Vec::new(),
                    rejected: Some(tunnel),
                };
            }
            // One-to-one gate 2: a live same-name tunnel whose committed
            // document shares the candidate's revision iat but not its
            // content is a same-version conflict. name-client's CAS rejects
            // this ordering with RejectedConflict before we get here; this
            // in-map re-check keeps the race window fail-closed instead of
            // letting two bindings stay current.
            if let Some(entries) = all_tunnel
                .verified_by_logical_did
                .get(&identity.logical_did)
            {
                let conflicting = entries.values().find(|entry| {
                    !entry.tunnel.is_closed()
                        && entry.document_revision.iat == identity.document_revision.iat
                        && entry.document_revision != identity.document_revision
                });
                if let Some(entry) = conflicting {
                    error!(
                        "reject authenticated inbound RTcp tunnel {} instance {}: verified \
                         document for {} conflicts at the same revision iat {} with active \
                         instance {} under {}",
                        tunnel_key,
                        tunnel.instance_id(),
                        identity.logical_did,
                        identity.document_revision.iat,
                        entry.instance_id,
                        entry.canonical_key
                    );
                    return InboundTunnelRegistration {
                        accepted: false,
                        rejection_reason: Some(format!(
                            "verified document for {} conflicts at revision {}",
                            identity.logical_did, identity.document_revision.iat
                        )),
                        replaced: None,
                        superseded: Vec::new(),
                        rejected: Some(tunnel),
                    };
                }
            }
        }

        if let Some(existing) = all_tunnel.tunnels.get(tunnel_key).cloned() {
            if !existing.is_closed() {
                let reason = format!(
                    "tunnel {} already has active instance {}; first accepted tunnel wins",
                    tunnel_key,
                    existing.instance_id()
                );
                info!(
                    "reject duplicate authenticated inbound RTcp tunnel {} instance {}: {}",
                    tunnel_key,
                    tunnel.instance_id(),
                    reason
                );
                return InboundTunnelRegistration {
                    accepted: false,
                    rejection_reason: Some(reason),
                    replaced: None,
                    superseded: Vec::new(),
                    rejected: Some(tunnel),
                };
            }
        }

        let old_tunnel = all_tunnel
            .tunnels
            .insert(tunnel_key.to_owned(), tunnel.clone());
        if let Some(old_tunnel) = old_tunnel.as_ref() {
            old_tunnel.mark_closed();
            all_tunnel.remove_instance_binding(old_tunnel.instance_id());
            info!(
                "replace authenticated inbound RTcp tunnel {}: instance {} -> {}",
                tunnel_key,
                old_tunnel.instance_id(),
                tunnel.instance_id()
            );
        } else {
            info!(
                "register authenticated inbound RTcp tunnel {} instance {}",
                tunnel_key,
                tunnel.instance_id()
            );
        }

        let mut superseded = Vec::new();
        if let Some(identity) = verified_identity {
            let logical_did = identity.logical_did.clone();
            let new_revision = identity.document_revision.clone();
            let new_entry = VerifiedTunnelIndexEntry {
                instance_id: tunnel.instance_id(),
                canonical_key: tunnel_key.to_owned(),
                document_revision: new_revision.clone(),
                tunnel: tunnel.clone(),
            };
            all_tunnel
                .verified_by_logical_did
                .entry(logical_did.clone())
                .or_default()
                .insert(tunnel.instance_id(), new_entry);
            all_tunnel.record_instance_binding(
                &tunnel,
                &logical_did,
                &identity.canonical_dev_did,
                tunnel_key,
            );

            let indexed: Vec<VerifiedTunnelIndexEntry> = all_tunnel
                .verified_by_logical_did
                .get(&logical_did)
                .map(|entries| entries.values().cloned().collect())
                .unwrap_or_default();
            let mut stale_instance_ids = Vec::new();

            for entry in indexed {
                if entry.instance_id == tunnel.instance_id() {
                    continue;
                }

                if entry.tunnel.is_closed() {
                    stale_instance_ids.push(entry.instance_id);
                    all_tunnel.remove_primary_if_instance(&entry.canonical_key, entry.instance_id);
                    continue;
                }

                if document_revision_is_strictly_older(&entry.document_revision, &new_revision) {
                    // Mark under the map lock so no operation can start on the
                    // superseded key after the new revision is published.
                    // Waiter cleanup and transport shutdown remain lock-free.
                    // Removing the entry below also releases the old canonical
                    // key's reverse binding, completing the name's move to the
                    // new canonical DEV DID in the same critical section.
                    entry.tunnel.mark_closed();
                    stale_instance_ids.push(entry.instance_id);
                    all_tunnel.remove_primary_if_instance(&entry.canonical_key, entry.instance_id);
                    info!(
                        "close superseded verified RTcp tunnel for {}: key {}, instance {}, \
                         revision {:?} -> {:?}",
                        logical_did,
                        entry.canonical_key,
                        entry.instance_id,
                        entry.document_revision,
                        new_revision
                    );
                    superseded.push(entry.tunnel);
                    continue;
                }

                if entry.document_revision == new_revision && entry.canonical_key != tunnel_key {
                    // One document implies one default key and thus one
                    // canonical tunnel key. If this impossible-looking state
                    // is observed, log it but do not invent an ordering.
                    // A same-iat *different* revision cannot reach this scan:
                    // gate 2 rejects it before the primary insert.
                    warn!(
                        "same verified document revision for {} is active under different \
                         canonical keys: {} (instance {}) and {} (instance {}); keep both",
                        logical_did,
                        entry.canonical_key,
                        entry.instance_id,
                        tunnel_key,
                        tunnel.instance_id()
                    );
                }
            }

            for instance_id in stale_instance_ids {
                all_tunnel.remove_instance_binding(instance_id);
            }
        }

        InboundTunnelRegistration {
            accepted: true,
            rejection_reason: None,
            replaced: old_tunnel,
            superseded,
            rejected: None,
        }
    }

    // Complete the post-authentication handshake milestone. The dedicated
    // commit lock serializes name-client's cache CAS together with map/index
    // publication:
    //
    // - if old A is indexed before new B commits, B's scan closes A;
    // - if B commits first, A cannot have received a successful old outcome
    //   outside the lock; its later add_verified_cache returns IgnoredOlder
    //   and A closes without indexing.
    //
    // This also closes the "A got Inserted but paused before indexing" gap:
    // B cannot commit or scan until A has published and released the guard.
    pub async fn complete_authenticated_inbound(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        verified_cache_entry: Option<PendingVerifiedCacheEntry>,
    ) -> NSResult<bool> {
        let registration = self
            .register_authenticated_inbound(tunnel_key, tunnel, verified_cache_entry)
            .await?;

        // The commit guard and map mutex are both gone before close() clears
        // waiters or shuts down a transport.
        Ok(Self::finish_authenticated_registration(registration).await)
    }

    // Register and return immediately after the atomic map publication. This
    // is the final await in the timeout-bounded inbound handshake path: all
    // transport shutdown and waiter cleanup happens after timeout returns.
    async fn register_authenticated_inbound(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        verified_cache_entry: Option<PendingVerifiedCacheEntry>,
    ) -> NSResult<InboundTunnelRegistration> {
        let registration = if let Some(entry) = verified_cache_entry {
            let _commit_guard = self.authenticated_commit_lock.lock().await;
            let logical_did = entry.identity.logical_did.clone();
            let document_revision = entry.identity.document_revision.clone();
            let (negative, authority_confirmed) = {
                let states = self.authority_confirmations.lock().await;
                match states.get(&logical_did) {
                    Some(AuthorityConfirmationState::Negative(negative)) => {
                        (Some(negative.clone()), false)
                    }
                    Some(AuthorityConfirmationState::Confirmed {
                        document_revision: confirmed_revision,
                        ..
                    }) if confirmed_revision == &document_revision => (None, true),
                    _ => (None, false),
                }
            };
            if let Some(negative) = negative {
                let reason = format!(
                    "authority Negative rejects identity {}: {} (at {}, rejected revision {:?})",
                    logical_did, negative.reason, negative.completed_at, negative.rejected_revision
                );
                warn!(
                    "reject authenticated inbound RTcp tunnel {} instance {} before cache commit: {}",
                    tunnel_key,
                    tunnel.instance_id(),
                    reason
                );
                tunnel.mark_closed();
                return Ok(InboundTunnelRegistration {
                    accepted: false,
                    rejection_reason: Some(reason),
                    replaced: None,
                    superseded: Vec::new(),
                    rejected: Some(tunnel),
                });
            }

            let verified_commit = RTcpInner::commit_verified_cache_entry(Some(entry))?;
            let _ = authority_confirmed;
            if let Some((identity, outcome)) = verified_commit.as_ref() {
                debug!(
                    "verified-cache arbitration for accepted device document {}: {:?}",
                    identity.logical_did, outcome
                );
            }
            self.arbitrate_authenticated_inbound(tunnel_key, tunnel, verified_commit)
                .await
        } else {
            self.arbitrate_authenticated_inbound(tunnel_key, tunnel, None)
                .await
        };

        Ok(registration)
    }

    #[cfg(test)]
    async fn complete_authenticated_inbound_with_outcome(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        verified_commit: Option<(VerifiedTunnelIdentity, VerifiedCommitOutcome)>,
    ) -> bool {
        let registration = if verified_commit.is_some() {
            let _commit_guard = self.authenticated_commit_lock.lock().await;
            let negative = if let Some((identity, _)) = verified_commit.as_ref() {
                match self
                    .authority_confirmations
                    .lock()
                    .await
                    .get(&identity.logical_did)
                    .cloned()
                {
                    Some(AuthorityConfirmationState::Negative(negative)) => {
                        Some((identity.logical_did.clone(), negative))
                    }
                    _ => None,
                }
            } else {
                None
            };
            if let Some((logical_did, negative)) = negative {
                let reason = format!(
                    "authority Negative rejects identity {}: {}",
                    logical_did, negative.reason
                );
                tunnel.mark_closed();
                InboundTunnelRegistration {
                    accepted: false,
                    rejection_reason: Some(reason),
                    replaced: None,
                    superseded: Vec::new(),
                    rejected: Some(tunnel),
                }
            } else {
                self.arbitrate_authenticated_inbound(tunnel_key, tunnel, verified_commit)
                    .await
            }
        } else {
            self.arbitrate_authenticated_inbound(tunnel_key, tunnel, None)
                .await
        };
        Self::finish_authenticated_registration(registration).await
    }

    async fn arbitrate_authenticated_inbound(
        &self,
        tunnel_key: &str,
        tunnel: RTcpTunnel,
        verified_commit: Option<(VerifiedTunnelIdentity, VerifiedCommitOutcome)>,
    ) -> InboundTunnelRegistration {
        let verified_identity = match verified_commit {
            Some((identity, outcome)) if outcome.stored() => {
                match DID::from_str(&identity.logical_did) {
                    Ok(did) if did.method != "dev" => Some(identity),
                    _ => {
                        // A cryptographically verified key DID may still be
                        // cached, but it is not a logical/named identity and
                        // must not gain a bucket in the revocation index.
                        debug!(
                            "do not index non-named verified RTcp identity {}",
                            identity.logical_did
                        );
                        None
                    }
                }
            }
            Some((identity, outcome)) => {
                warn!(
                    "reject authenticated inbound RTcp tunnel {} instance {} for verified \
                     identity {} after cache arbitration: {:?}",
                    tunnel_key,
                    tunnel.instance_id(),
                    identity.logical_did,
                    outcome
                );
                // The instance may already have been marked closed by a
                // concurrent kick. compare-and-remove makes this cleanup safe.
                tunnel.mark_closed();
                self.remove_if_current(tunnel_key, &tunnel).await;
                return InboundTunnelRegistration {
                    accepted: false,
                    rejection_reason: Some(format!(
                        "verified cache arbitration rejected identity {}: {:?}",
                        identity.logical_did, outcome
                    )),
                    replaced: None,
                    superseded: Vec::new(),
                    rejected: Some(tunnel),
                };
            }
            None => None,
        };

        self.replace_authenticated_inbound(tunnel_key, tunnel, verified_identity)
            .await
    }

    async fn finish_authenticated_registration(registration: InboundTunnelRegistration) -> bool {
        if let Some(rejected) = registration.rejected {
            rejected.close().await;
        }
        if let Some(replaced) = registration.replaced {
            replaced.close().await;
        }
        for superseded in registration.superseded {
            superseded.close().await;
        }
        registration.accepted
    }

    // Remove only when the map still points at the exact instance whose run
    // loop is exiting. A superseded tunnel must never delete its replacement.
    // Its secondary-index entry is independently compare-removed even when
    // the primary slot has already moved to a newer instance.
    pub async fn remove_if_current(&self, tunnel_key: &str, tunnel: &RTcpTunnel) -> bool {
        let mut all_tunnel = self.tunnel_map.lock().await;
        let is_current = all_tunnel
            .tunnels
            .get(tunnel_key)
            .map(|current| current.is_same_instance(tunnel))
            .unwrap_or(false);
        if is_current {
            all_tunnel.tunnels.remove(tunnel_key);
            debug!(
                "remove current RTcp tunnel {} instance {}",
                tunnel_key,
                tunnel.instance_id()
            );
        } else {
            debug!(
                "skip removing stale RTcp tunnel {} instance {}",
                tunnel_key,
                tunnel.instance_id()
            );
        }
        all_tunnel.remove_instance_binding(tunnel.instance_id());
        is_current
    }

    async fn detach_verified_identity_instances(
        &self,
        logical_did: &str,
        reason: &str,
    ) -> Vec<RTcpTunnel> {
        let mut all_tunnel = self.tunnel_map.lock().await;
        let bound_instance_ids: Vec<u64> = all_tunnel
            .binding_by_instance
            .iter()
            .filter(|(_, binding)| binding.logical_did == logical_did)
            .map(|(instance_id, _)| *instance_id)
            .collect();
        let mut tunnels = Vec::with_capacity(bound_instance_ids.len());
        for instance_id in bound_instance_ids {
            let Some(binding) = all_tunnel.binding_by_instance.get(&instance_id).cloned() else {
                continue;
            };
            let revision = all_tunnel
                .verified_by_logical_did
                .get(logical_did)
                .and_then(|entries| entries.get(&instance_id))
                .map(|entry| entry.document_revision.clone());
            binding.tunnel.mark_closed();
            all_tunnel.remove_primary_if_instance(&binding.canonical_key, instance_id);
            all_tunnel.remove_instance_binding(instance_id);
            info!(
                "close verified RTcp tunnel for {} after {}: key {}, instance {}, revision {:?}",
                logical_did, reason, binding.canonical_key, instance_id, revision
            );
            tunnels.push(binding.tunnel);
        }
        tunnels
    }

    async fn complete_authority_negative_if_current(
        &self,
        logical_did: &str,
        ticket: &AuthorityConfirmationTicket,
        completed_at: u64,
        reason: &str,
    ) -> usize {
        let commit_guard = self.authenticated_commit_lock.lock().await;
        let mut states = self.authority_confirmations.lock().await;
        if !matches!(
            states.get(logical_did),
            Some(AuthorityConfirmationState::InFlight(current)) if current == ticket
        ) {
            debug!(
                "ignore stale RTCP authority Negative for {} revision {:?}",
                logical_did, ticket.document_revision
            );
            return 0;
        }
        states.insert(
            logical_did.to_string(),
            AuthorityConfirmationState::Negative(AuthorityNegativeState {
                completed_at,
                generation: ticket.generation,
                reason: reason.to_string(),
                rejected_revision: Some(ticket.document_revision.clone()),
            }),
        );
        drop(states);

        let tunnels = self
            .detach_verified_identity_instances(logical_did, reason)
            .await;
        drop(commit_guard);
        let count = tunnels.len();
        for tunnel in tunnels {
            tunnel.close().await;
        }
        count
    }

    #[cfg(test)]
    async fn force_authority_negative(
        &self,
        logical_did: &str,
        rejected_revision: Option<DocRevision>,
        reason: &str,
    ) -> usize {
        let commit_guard = self.authenticated_commit_lock.lock().await;
        let generation = self
            .authority_state_generation
            .fetch_add(1, Ordering::Relaxed);
        self.authority_confirmations.lock().await.insert(
            logical_did.to_string(),
            AuthorityConfirmationState::Negative(AuthorityNegativeState {
                completed_at: buckyos_get_unix_timestamp(),
                generation,
                reason: reason.to_string(),
                rejected_revision,
            }),
        );
        let tunnels = self
            .detach_verified_identity_instances(logical_did, reason)
            .await;
        drop(commit_guard);
        let count = tunnels.len();
        for tunnel in tunnels {
            tunnel.close().await;
        }
        count
    }

    // Generic identity shutdown remains available for non-authority callers.
    // Authority negatives use complete_authority_negative_if_current so the
    // state write and this detach share one commit-lock critical section.
    pub async fn close_verified_identity(&self, logical_did: &str, reason: &str) -> usize {
        let commit_guard = self.authenticated_commit_lock.lock().await;
        let tunnels = self
            .detach_verified_identity_instances(logical_did, reason)
            .await;
        drop(commit_guard);
        let count = tunnels.len();
        for tunnel in tunnels {
            tunnel.close().await;
        }
        count
    }

    async fn upgrade_verified_identity_revision_trust(
        &self,
        logical_did: &str,
        document_revision: &DocRevision,
        trust: RtcpIdentityTrust,
    ) -> usize {
        let tunnels: Vec<RTcpTunnel> = self
            .tunnel_map
            .lock()
            .await
            .verified_by_logical_did
            .get(logical_did)
            .map(|entries| {
                entries
                    .values()
                    .filter(|entry| {
                        !entry.tunnel.is_closed() && &entry.document_revision == document_revision
                    })
                    .map(|entry| entry.tunnel.clone())
                    .collect()
            })
            .unwrap_or_default();
        for tunnel in &tunnels {
            tunnel.upgrade_identity_trust(trust);
        }
        tunnels.len()
    }

    #[cfg(test)]
    async fn primary_len(&self) -> usize {
        self.tunnel_map.lock().await.tunnels.len()
    }

    #[cfg(test)]
    async fn verified_identity_len(&self, logical_did: &str) -> usize {
        self.tunnel_map
            .lock()
            .await
            .verified_by_logical_did
            .get(logical_did)
            .map(HashMap::len)
            .unwrap_or(0)
    }

    #[cfg(test)]
    async fn is_verified_instance_indexed(&self, tunnel: &RTcpTunnel) -> bool {
        self.tunnel_map
            .lock()
            .await
            .binding_by_instance
            .contains_key(&tunnel.instance_id())
    }

    #[cfg(test)]
    async fn bound_logical_for_dev(&self, canonical_dev_did: &str) -> Option<String> {
        self.tunnel_map
            .lock()
            .await
            .binding_by_canonical_dev
            .get(canonical_dev_did)
            .map(|binding| binding.logical_did.clone())
    }

    #[cfg(test)]
    async fn binding_len(&self) -> usize {
        let state = self.tunnel_map.lock().await;
        debug_assert_eq!(
            state.binding_by_instance.len(),
            state
                .binding_by_canonical_dev
                .values()
                .map(|binding| binding.instances.len())
                .sum::<usize>(),
            "binding index directions must stay consistent"
        );
        state.binding_by_instance.len()
    }
}
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "rtcp_tests.rs"]
mod tests;
