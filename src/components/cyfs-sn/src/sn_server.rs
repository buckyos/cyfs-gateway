use crate::api::{
    handle_aicc, handle_auth, handle_bns_proxy, handle_device, handle_dns, handle_domain,
    handle_user, handle_zone,
};
use crate::name_info_cache::{
    NameInfoCache, NameInfoCacheQueryResult, NameInfoCacheRef, MIN_NAME_INFO_CACHE_TTL_SECS,
};
use crate::sn_aicc::AiccConfigFile;
use crate::sn_auth_manager::SnAuthManager;
use crate::sn_bns_proxy::{
    SNBnsProxyConfig, SnBnsControllerBindingStoreRef, SnBnsProxy, SnBnsProxyController,
    SqliteSnBnsControllerBindingStore,
};
use crate::sn_bns_reader::BnsRpcDocumentReader;
use crate::sn_bns_signer::{
    BoundControllerKeyManager, SnBnsControllerKeySpec, SnBnsProxyOperation, SnBnsTxSigner,
};
use crate::sn_did_resolver::{
    key_like_string_to_jwk, normalize_sn_did_doc_type, owner_key_from_config, SnDidResolveRequest,
    SnDidVersionQuery,
    SnDidResolverProfile, SnDidResolverRef, SnResolverBackedDidResolver,
    SN_DID_RESOLVER_ROUTE_PREFIX,
};
use crate::sn_dns_proof::{DnsTxtResolverRef, DohDnsTxtResolver, DEFAULT_PKX_DOH_URL};
use crate::sn_resolver::{
    BnsDocumentReader, SnAuthDbRelayResolverReader, SnAuthResolverReader, SnAuthoritativeDnsResult,
    SnDeviceInfoResolverReader, SnResolver, SnResolverConfig, SnResolverErrorKind, SnResolverRef,
};
use crate::{
    AllocateZoneRelayReq, GeoIpResolverConfig, RelayAllocationConfig, RelayNodeRegistration,
    SnAuthDBRef, SnAuthDbClient, SnDeviceEndpointUpdate, SnDeviceInfoDBRef, SnDeviceInfoDbClient,
    SnDeviceRole, SnDeviceState, SnDeviceStateUpdate, SnEndpointProtocol, SnEndpointScope,
    SnEndpointSource, SnNatType, SnResult, SqliteSnAuthDB, SqliteSnDeviceInfoDB, XdbGeoIpResolver,
};
use ::kRPC::*;
use async_trait::async_trait;
use bns_client::{
    canonical_bns_name, BnsEvmClientConfig, BnsEvmControllerClient, BnsRpcApi, BnsRpcClient,
    BnsSystemInfo, Principal, SnBnsController, SnBnsControllerConfig, SqliteSnBnsWriteRequestStore,
};
use buckyos_kit::{get_buckyos_service_data_dir, is_valid_name, NameType};
pub use cyfs_gateway_api::SnOodInfo as OODInfo;
use cyfs_gateway_api::{
    normalize_sn_region_id_hint, parse_sn_region_probe_config, SnCheckActiveCodeResp, SnOodState,
    SnRegionProbeConfig, SN_REGION_PROBE_CONFIG_PATH, SN_REGION_PROBE_MAX_CONFIG_BYTES,
};
use cyfs_gateway_lib::server_err;
use cyfs_gateway_lib::{
    get_gateway_main_config_dir, qa_json_to_rpc_request, DnsQueryResult,
    HttpRequestProcessChainVars, HttpServer, NameServer, QAServer, RevalidatingCache, Server,
    ServerConfig, ServerContextRef, ServerError, ServerErrorCode, ServerFactory, ServerResult,
    StreamInfo,
};
use http::{Method, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use log::*;
use name_client::*;
use name_lib::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use std::{
    net::{IpAddr, Ipv4Addr},
    result::Result,
};

const CLEAR_STATE_ACTIVE_CODE: &str = "zX6cV7bN8mK9lJ0hG1fD";
const RESERVED_USER_NAMES_FILE_ENV: &str = "BUCKYOS_SN_RESERVED_NAMES_FILE";
const RESERVED_USER_NAMES_FILE: &str = "reserved_user_names.txt";
const WHITELIST_USER_NAMES_FILE_ENV: &str = "BUCKYOS_SN_WHITELIST_NAMES_FILE";
const WHITELIST_USER_NAMES_FILE: &str = "whitelist_user_names.txt";
/// DNS label 的长度上限；BNS 自己允许更长，但用户名还要当子域名用。
const MAX_USER_NAME_LABEL_LEN: usize = 63;
const INTERNAL_ZONE_RESOLVER_ADDR: &str = "127.0.0.1:3180";
const REGION_PROBE_HTTP_CACHE_MAX_AGE_SECS: u64 = 300;

#[derive(Clone, Debug, Eq, PartialEq)]
enum RegionProbeFileFingerprint {
    Present {
        len: u64,
        modified: Option<SystemTime>,
    },
    Missing,
}

#[derive(Clone)]
struct PublishedRegionProbeConfig {
    config: SnRegionProbeConfig,
    semantic_json: Arc<Value>,
    body: Arc<[u8]>,
    etag: Arc<str>,
}

#[derive(Clone)]
enum RegionProbeConfigStatus {
    NotConfigured,
    Available(Arc<PublishedRegionProbeConfig>),
    Unavailable(Arc<str>),
}

struct RegionProbeConfigFileState {
    fingerprint: Option<RegionProbeFileFingerprint>,
    status: RegionProbeConfigStatus,
    last_accepted: Option<Arc<PublishedRegionProbeConfig>>,
}

#[derive(Default)]
struct RegionProbeResponseMetrics {
    ok: AtomicU64,
    not_modified: AtomicU64,
    not_found: AtomicU64,
    unavailable: AtomicU64,
}

struct RegionProbeConfigPublisher {
    path: Option<PathBuf>,
    state: RwLock<RegionProbeConfigFileState>,
    metrics: RegionProbeResponseMetrics,
}

impl RegionProbeConfigPublisher {
    fn new(path: Option<PathBuf>) -> Self {
        let publisher = Self {
            path,
            state: RwLock::new(RegionProbeConfigFileState {
                fingerprint: None,
                status: RegionProbeConfigStatus::NotConfigured,
                last_accepted: None,
            }),
            metrics: RegionProbeResponseMetrics::default(),
        };
        publisher.refresh();
        publisher
    }

    fn load_file(path: &Path) -> std::result::Result<PublishedRegionProbeConfig, String> {
        let body = std::fs::read(path).map_err(|error| {
            format!(
                "read region probe config {} failed: {}",
                path.display(),
                error
            )
        })?;
        if body.len() > SN_REGION_PROBE_MAX_CONFIG_BYTES {
            return Err(format!(
                "region probe config {} exceeds {} bytes",
                path.display(),
                SN_REGION_PROBE_MAX_CONFIG_BYTES
            ));
        }
        let config = parse_sn_region_probe_config(body.as_slice()).map_err(|error| {
            format!(
                "validate region probe config {} failed: {}",
                path.display(),
                error
            )
        })?;
        let semantic_json = serde_json::from_slice(body.as_slice()).map_err(|error| {
            format!(
                "parse region probe config {} for version tracking failed: {}",
                path.display(),
                error
            )
        })?;
        let etag = format!("\"{}\"", hex::encode(Sha256::digest(body.as_slice())));
        Ok(PublishedRegionProbeConfig {
            config,
            semantic_json: Arc::new(semantic_json),
            body: Arc::from(body),
            etag: Arc::from(etag),
        })
    }

    fn refresh(&self) {
        let Some(path) = self.path.as_ref() else {
            return;
        };
        let metadata = std::fs::metadata(path);
        let fingerprint = match metadata.as_ref() {
            Ok(metadata) => RegionProbeFileFingerprint::Present {
                len: metadata.len(),
                modified: metadata.modified().ok(),
            },
            Err(_) => RegionProbeFileFingerprint::Missing,
        };
        if self
            .state
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .fingerprint
            .as_ref()
            == Some(&fingerprint)
        {
            return;
        }

        let last_accepted = self
            .state
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .last_accepted
            .clone();
        let status = match metadata {
            Ok(metadata) if metadata.len() > SN_REGION_PROBE_MAX_CONFIG_BYTES as u64 => {
                RegionProbeConfigStatus::Unavailable(Arc::from(format!(
                    "region probe config {} exceeds {} bytes",
                    path.display(),
                    SN_REGION_PROBE_MAX_CONFIG_BYTES
                )))
            }
            Ok(_) => match Self::load_file(path) {
                Ok(published)
                    if last_accepted.as_ref().is_some_and(|previous| {
                        previous.config.config_version == published.config.config_version
                            && previous.semantic_json != published.semantic_json
                    }) =>
                {
                    RegionProbeConfigStatus::Unavailable(Arc::from(format!(
                        "region probe config {} changed content without changing config_version {}",
                        path.display(),
                        published.config.config_version
                    )))
                }
                Ok(published) => {
                    info!(
                        "SN region probe config loaded: path={} schema_version={} config_version={} regions={} etag={}",
                        path.display(),
                        published.config.schema_version,
                        published.config.config_version,
                        published.config.regions.len(),
                        published.etag
                    );
                    RegionProbeConfigStatus::Available(Arc::new(published))
                }
                Err(error) => RegionProbeConfigStatus::Unavailable(Arc::from(error)),
            },
            Err(error) => RegionProbeConfigStatus::Unavailable(Arc::from(format!(
                "stat region probe config {} failed: {}",
                path.display(),
                error
            ))),
        };
        if let RegionProbeConfigStatus::Unavailable(error) = &status {
            warn!("SN region probe config unavailable: {}", error);
        }
        let next_last_accepted = match &status {
            RegionProbeConfigStatus::Available(published) => Some(published.clone()),
            _ => last_accepted,
        };
        *self
            .state
            .write()
            .unwrap_or_else(|error| error.into_inner()) = RegionProbeConfigFileState {
            fingerprint: Some(fingerprint),
            status,
            last_accepted: next_last_accepted,
        };
    }

    fn status(&self) -> RegionProbeConfigStatus {
        self.refresh();
        self.state
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .status
            .clone()
    }

    fn record(&self, status: StatusCode) {
        let counter = match status {
            StatusCode::OK => &self.metrics.ok,
            StatusCode::NOT_MODIFIED => &self.metrics.not_modified,
            StatusCode::NOT_FOUND => &self.metrics.not_found,
            _ => &self.metrics.unavailable,
        };
        let count = counter.fetch_add(1, Ordering::Relaxed) + 1;
        debug!(
            "SN region probe config response: status={} count={}",
            status, count
        );
    }
}

fn is_internal_zone_resolver_ingress(info: &StreamInfo) -> bool {
    info.dst_addr
        .as_deref()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .map(|addr| {
            addr == INTERNAL_ZONE_RESOLVER_ADDR
                .parse::<SocketAddr>()
                .expect("internal Zone Resolver address is a constant")
        })
        .unwrap_or(false)
}

fn is_filtered_zonegate_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ipv4) => {
            if ipv4.is_loopback() {
                return true;
            }

            let octets = ipv4.octets();
            octets[0] == 172 && (16..=31).contains(&octets[1])
        }
        IpAddr::V6(ipv6) => ipv6.is_loopback(),
    }
}

fn push_exportable_device_ip(address_vec: &mut Vec<IpAddr>, ip: IpAddr) {
    if is_filtered_zonegate_ip(ip) {
        return;
    }

    if !address_vec.contains(&ip) {
        address_vec.push(ip);
    }
}

fn collect_device_report_ips_from_json(value: Option<&Value>, result: &mut Vec<IpAddr>) {
    let Some(value) = value else {
        return;
    };

    for key in ["ip", "ips", "all_ip", "addresses"] {
        let Some(ip_values) = value.get(key) else {
            continue;
        };

        if let Some(ip_str) = ip_values.as_str() {
            if let Some(ip) = parse_ip_or_socket_addr(ip_str) {
                push_exportable_device_ip(result, ip);
            }
            continue;
        }

        if let Some(ip_values) = ip_values.as_array() {
            for ip_str in ip_values.iter().filter_map(|v| v.as_str()) {
                if let Some(ip) = parse_ip_or_socket_addr(ip_str) {
                    push_exportable_device_ip(result, ip);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SnRpcPath {
    Root,
    Auth,
    DeviceInfo,
    BnsProxy,
    Aicc,
    InternalRoot,
}

fn parse_ip_or_socket_addr(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
}

fn get_request_client_ip(
    req: &http::Request<BoxBody<Bytes, ServerError>>,
    info: &StreamInfo,
) -> Option<IpAddr> {
    req.extensions()
        .get::<HttpRequestProcessChainVars>()
        .and_then(|vars| vars.req_real_remote_ip.as_deref())
        .and_then(parse_ip_or_socket_addr)
        .or_else(|| {
            info.real_src_addr
                .as_deref()
                .and_then(parse_ip_or_socket_addr)
        })
        .or_else(|| info.src_addr.as_deref().and_then(parse_ip_or_socket_addr))
}

fn is_internal_rpc_client_allowed(client_ip: IpAddr) -> bool {
    client_ip.is_loopback()
}

impl SnRpcPath {
    fn parse(path: &str) -> Option<Self> {
        match path {
            "/" => Some(Self::InternalRoot),
            "/kapi/sn" => Some(Self::Root),
            "/kapi/sn/auth" => Some(Self::Auth),
            "/kapi/sn/deviceinfo" => Some(Self::DeviceInfo),
            "/kapi/sn/bns-proxy" => Some(Self::BnsProxy),
            "/kapi/aicc" => Some(Self::Aicc),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Root => "/kapi/sn",
            Self::Auth => "/kapi/sn/auth",
            Self::DeviceInfo => "/kapi/sn/deviceinfo",
            Self::BnsProxy => "/kapi/sn/bns-proxy",
            Self::Aicc => "/kapi/aicc",
            Self::InternalRoot => "/",
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) struct RegisteredDeviceKey {
    pub(crate) zone: String,
    pub(crate) device_name: String,
}

#[derive(Clone, Copy, Debug)]
struct BnsDnsCacheState {
    generation: u64,
    bypass_until: Instant,
}

#[derive(Clone, Debug)]
struct BnsDnsCacheQueryState {
    username: String,
    generation: u64,
    bypassed: bool,
}

// A relay asks "which OOD serves this hostname" once for every connection it
// forwards. With remote AuthDB / DeviceInfoDB providers the answer takes several
// S2S reads, and their own read caches (5 s and 1 s) are too short to cover a
// person opening a page now and then, so most new connections waited for them.
// The last answer is used as is for FRESH_FOR; after that it still answers the
// connection at hand while it is recomputed behind it, until it is older than
// USABLE_FOR. A change made on the SN (ban, self_cert, another gateway device)
// therefore reaches a hostname that is in use within FRESH_FOR plus one
// connection, and a hostname left idle for less than USABLE_FOR gets one
// connection routed by the previous answer.
const HOSTNAME_OOD_FRESH_FOR: Duration = Duration::from_secs(5);
const HOSTNAME_OOD_USABLE_FOR: Duration = Duration::from_secs(10 * 60);
const HOSTNAME_OOD_CACHE_CAPACITY: usize = 32 * 1024;

#[derive(Clone)]
pub struct SNServer {
    id: String,
    auth_db: SnAuthDBRef,
    device_info_db: SnDeviceInfoDBRef,
    auth: Arc<SnAuthManager>,
    name_info_cache: NameInfoCacheRef,
    user_dns_cache_revision: Arc<AtomicU64>,
    bns_dns_cache_state: Arc<RwLock<HashMap<String, BnsDnsCacheState>>>,
    resolver: SnResolverRef,
    did_resolver: SnDidResolverRef,
    bns_proxy: Option<Arc<SnBnsProxy>>,
    /// user_domain PKX proof 专用的外部 DNS 查询（不走 SN 自身解析路径）。
    pkx_txt_resolver: DnsTxtResolverRef,
    /// `did:bns:<username>` owner document / authority key 读取（PKX 权威来源）。
    bns_owner_reader: Arc<BnsRpcDocumentReader>,
    region_probe_config: Arc<RegionProbeConfigPublisher>,
    region_probe_diagnosed_etag: Arc<RwLock<Option<String>>>,
    aicc_config: Arc<AiccConfigFile>,
    /// `auth.owner_login` 声明的 jti → exp；只在本进程内防重放。
    owner_login_jti: Arc<std::sync::Mutex<HashMap<String, u64>>>,
    /// Last `resolve_ood_by_hostname` answers; only set when the databases are
    /// read through a remote provider (see `HOSTNAME_OOD_FRESH_FOR`).
    hostname_ood_cache: Option<Arc<RevalidatingCache<OODInfo>>>,
}

impl SNServer {
    fn parse_server_ip(ip: Option<&str>) -> ServerResult<Option<IpAddr>> {
        ip.map(|ip| {
            IpAddr::from_str(ip).map_err(|error| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "invalid SN server ip {}: {}",
                    ip,
                    error
                )
            })
        })
        .transpose()
    }

    fn rewrite_rpc_method(mut req: RPCRequest, method: &str) -> RPCRequest {
        req.method = method.to_string();
        req
    }

    fn canonical_method_name(method: &str) -> String {
        method.to_string()
    }

    fn preferred_rpc_path(method: &str) -> SnRpcPath {
        match method {
            method if method.starts_with("auth.") => SnRpcPath::Auth,
            "user.get_profile"
            | "user.set_self_cert"
            | "user.add_dns_record"
            | "user.remove_dns_record"
            | "user.list_dns_records"
            | "zone.get_info"
            | "domain.bind"
            | "domain.unbind" => SnRpcPath::Auth,
            "device.register"
            | "device.update"
            | "device.get"
            | "device.list"
            | "deviceinfo.resolve_ood_by_did"
            | "deviceinfo.resolve_ood_by_hostname" => SnRpcPath::DeviceInfo,
            "bns.publish_dns_txt" | "bns.publish_document" | "owner.remove_bound_zone" => {
                SnRpcPath::BnsProxy
            }
            "provider.profile" => SnRpcPath::Aicc,
            // internal/admin only：不在外部 HTTP 路径开放（QA/loopback 通道可用）。
            "bns.publish_relay_assignment" | "bns.register_name_bootstrap" => {
                SnRpcPath::InternalRoot
            }
            "admin.clear_state_by_active_code" => SnRpcPath::InternalRoot,
            _ => SnRpcPath::Root,
        }
    }

    fn user_names_file(env_key: &str, default_file_name: &str) -> PathBuf {
        std::env::var_os(env_key)
            .map(PathBuf::from)
            .unwrap_or_else(|| get_buckyos_service_data_dir("sn").join(default_file_name))
    }

    /// 读一份用户名清单（一行一个，`#` 开头为注释）。每次校验时现读，改文件不用重启。
    fn load_user_names(env_key: &str, default_file_name: &str) -> HashSet<String> {
        let path = Self::user_names_file(env_key, default_file_name);
        let content = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) => {
                if path.exists() {
                    warn!("failed to read user names file {}: {}", path.display(), err);
                } else {
                    debug!("user names file not found: {}", path.display());
                }
                return HashSet::new();
            }
        };

        content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.to_lowercase())
            .collect()
    }

    /// 白名单里的名字不受长度下限（`is_valid_name` 要求 7 个字符以上）和内置黑名单限制，
    /// 但仍须是合法的 DNS label：小写字母开头，只含小写字母、数字和 `-`，不以 `-` 结尾。
    fn is_whitelisted_user_name(username: &str) -> bool {
        username.len() <= MAX_USER_NAME_LABEL_LEN
            && username.starts_with(|c: char| c.is_ascii_lowercase())
            && !username.ends_with('-')
            && username
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && Self::load_user_names(WHITELIST_USER_NAMES_FILE_ENV, WHITELIST_USER_NAMES_FILE)
                .contains(username)
    }

    pub(crate) fn validate_registration_username(
        username: &str,
    ) -> std::result::Result<(), String> {
        if username.is_empty() {
            return Err("username is empty".to_string());
        }
        if username.contains('.') {
            return Err("username does not meet naming rules".to_string());
        }
        if !is_valid_name(username, NameType::User) && !Self::is_whitelisted_user_name(username) {
            return Err("username does not meet naming rules".to_string());
        }
        if canonical_bns_name(username).is_err() {
            return Err("username does not meet naming rules".to_string());
        }
        // 保留名优先于白名单：两份清单都有同一个名字时，按保留处理。
        if Self::load_user_names(RESERVED_USER_NAMES_FILE_ENV, RESERVED_USER_NAMES_FILE)
            .contains(username)
        {
            return Err("username is reserved by server".to_string());
        }
        Ok(())
    }

    fn is_method_allowed_on_path(method: &str, path: SnRpcPath) -> bool {
        match path {
            SnRpcPath::Auth
            | SnRpcPath::DeviceInfo
            | SnRpcPath::BnsProxy
            | SnRpcPath::Aicc
            | SnRpcPath::InternalRoot => Self::preferred_rpc_path(method) == path,
            SnRpcPath::Root => false,
        }
    }

    pub async fn new(
        server_config: SNServerConfig,
        auth_db: SnAuthDBRef,
        device_info_db: SnDeviceInfoDBRef,
        bns_client: BnsRpcClient,
        bns_proxy: Option<Arc<SnBnsProxy>>,
    ) -> ServerResult<Self> {
        let region_probe_config = Arc::new(RegionProbeConfigPublisher::new(
            server_config
                .region_probe_config_path
                .as_deref()
                .map(resolve_config_file_path),
        ));
        let aicc_config = Arc::new(AiccConfigFile::new(
            server_config
                .aicc_config_path
                .as_deref()
                .map(resolve_config_file_path),
        ));
        let server_host = server_config.host;
        let server_ip = Self::parse_server_ip(server_config.ip.as_deref())?;
        let server_aliases = server_config.aliases;
        let boot_jwt = server_config.boot_jwt;
        let owner_pkx = server_config.owner_pkx;
        let device_jwt = server_config.device_jwt;
        let auth = Arc::new(
            SnAuthManager::new(server_config.auth_data_dir.as_deref())
                .await
                .map_err(|error| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "init sn auth manager failed: {}",
                        error
                    )
                })?,
        );
        let resolver_config = SnResolverConfig::new(
            server_host.clone(),
            server_ip,
            boot_jwt,
            owner_pkx,
            device_jwt,
        )
        .with_aliases(server_aliases);
        let auth_reader = Arc::new(SnAuthResolverReader::new(auth_db.clone()));
        let bns_owner_reader = Arc::new(BnsRpcDocumentReader::new(bns_client));
        let resolver = SnResolver::new_with_bns(
            resolver_config,
            auth_reader.clone(),
            bns_owner_reader.clone(),
        )
        .with_device_online_reader(Arc::new(SnDeviceInfoResolverReader::new(
            device_info_db.clone(),
        )))
        .with_relay_reader(Arc::new(SnAuthDbRelayResolverReader::new(auth_db.clone())));
        let resolver = Arc::new(resolver);
        let did_resolver =
            SnResolverBackedDidResolver::new_ref(resolver.clone(), auth_reader, server_host);
        let pkx_txt_resolver = DohDnsTxtResolver::new_ref(
            server_config
                .pkx_doh_url
                .as_deref()
                .unwrap_or(DEFAULT_PKX_DOH_URL),
        );

        let server = SNServer {
            id: server_config.id,
            auth_db,
            device_info_db,
            auth,
            name_info_cache: NameInfoCache::new_ref(),
            user_dns_cache_revision: Arc::new(AtomicU64::new(0)),
            bns_dns_cache_state: Arc::new(RwLock::new(HashMap::new())),
            resolver,
            did_resolver,
            bns_proxy,
            pkx_txt_resolver,
            bns_owner_reader,
            region_probe_config,
            region_probe_diagnosed_etag: Arc::new(RwLock::new(None)),
            aicc_config,
            owner_login_jti: Arc::new(std::sync::Mutex::new(HashMap::new())),
            hostname_ood_cache: None,
        };
        server.diagnose_region_probe_relay_namespaces().await;
        Ok(server)
    }

    /// Answer `resolve_ood_by_hostname` from the previous answer while it is
    /// recomputed in the background. Only positive answers are kept: a hostname
    /// that does not resolve is looked up every time.
    pub fn with_hostname_ood_cache(mut self, cache: RevalidatingCache<OODInfo>) -> Self {
        self.hostname_ood_cache = Some(Arc::new(cache));
        self
    }

    async fn diagnose_region_probe_relay_namespaces(&self) {
        let RegionProbeConfigStatus::Available(published) = self.region_probe_config.status()
        else {
            return;
        };
        if self
            .region_probe_diagnosed_etag
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .as_deref()
            == Some(published.etag.as_ref())
        {
            return;
        }
        let nodes = match self.auth_db.list_relay_nodes().await {
            Ok(nodes) => nodes,
            Err(error) => {
                warn!(
                    "cannot diagnose Region probe config against relay namespace: {}",
                    error
                );
                return;
            }
        };
        let mut relay_regions = HashSet::new();
        for node in nodes {
            if let Some(region) = node.region.as_deref().and_then(normalize_sn_region_id_hint) {
                relay_regions.insert(region);
            }
            for tag in node.tags {
                let Some((namespace, value)) = tag.split_once(':') else {
                    continue;
                };
                if namespace.trim().eq_ignore_ascii_case("region") {
                    if let Some(region) = normalize_sn_region_id_hint(value) {
                        relay_regions.insert(region);
                    }
                }
            }
        }

        for region in &published.config.regions {
            if !relay_regions.contains(region.region_id.as_str()) {
                warn!(
                    "SN region probe config region has no currently registered relay namespace match: config_version={} region_id={}",
                    published.config.config_version,
                    region.region_id
                );
            }
        }
        *self
            .region_probe_diagnosed_etag
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(published.etag.to_string());
        for relay_region in relay_regions {
            if !published
                .config
                .regions
                .iter()
                .any(|region| region.region_id == relay_region)
            {
                debug!(
                    "registered relay region is not advertised for probing: config_version={} region_id={}",
                    published.config.config_version, relay_region
                );
            }
        }
    }

    fn if_none_match_matches(value: &str, etag: &str) -> bool {
        let expected = etag.strip_prefix("W/").unwrap_or(etag);
        value.split(',').any(|candidate| {
            let candidate = candidate.trim();
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == expected
        })
    }

    fn region_probe_response(
        &self,
        request: &http::Request<BoxBody<Bytes, ServerError>>,
    ) -> http::Response<BoxBody<Bytes, ServerError>> {
        if request.method() != Method::GET {
            self.region_probe_config
                .record(StatusCode::METHOD_NOT_ALLOWED);
            return Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header("Access-Control-Allow-Origin", "*")
                .header("Allow", "GET, OPTIONS")
                .body(BoxBody::new(
                    Full::new(Bytes::from_static(b"Method Not Allowed"))
                        .map_err(|never| match never {})
                        .boxed(),
                ))
                .unwrap();
        }

        match self.region_probe_config.status() {
            RegionProbeConfigStatus::NotConfigured => {
                self.region_probe_config.record(StatusCode::NOT_FOUND);
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("Access-Control-Allow-Origin", "*")
                    .header(
                        "Cache-Control",
                        format!("public, max-age={REGION_PROBE_HTTP_CACHE_MAX_AGE_SECS}"),
                    )
                    .body(BoxBody::new(
                        Full::new(Bytes::from_static(b"Not Found"))
                            .map_err(|never| match never {})
                            .boxed(),
                    ))
                    .unwrap()
            }
            RegionProbeConfigStatus::Unavailable(error) => {
                warn!("SN region probe config GET unavailable: {}", error);
                self.region_probe_config
                    .record(StatusCode::SERVICE_UNAVAILABLE);
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("Access-Control-Allow-Origin", "*")
                    .header("Cache-Control", "no-store")
                    .body(BoxBody::new(
                        Full::new(Bytes::from_static(b"Region probe config unavailable"))
                            .map_err(|never| match never {})
                            .boxed(),
                    ))
                    .unwrap()
            }
            RegionProbeConfigStatus::Available(published) => {
                if published.config.expires_at <= chrono::Utc::now() {
                    warn!(
                        "SN region probe config GET unavailable: config_version={} is expired",
                        published.config.config_version
                    );
                    self.region_probe_config
                        .record(StatusCode::SERVICE_UNAVAILABLE);
                    return Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header("Access-Control-Allow-Origin", "*")
                        .header("Cache-Control", "no-store")
                        .body(BoxBody::new(
                            Full::new(Bytes::from_static(b"Region probe config unavailable"))
                                .map_err(|never| match never {})
                                .boxed(),
                        ))
                        .unwrap();
                }
                let cache_control =
                    format!("public, max-age={REGION_PROBE_HTTP_CACHE_MAX_AGE_SECS}");
                if request
                    .headers()
                    .get(http::header::IF_NONE_MATCH)
                    .and_then(|value| value.to_str().ok())
                    .is_some_and(|value| {
                        Self::if_none_match_matches(value, published.etag.as_ref())
                    })
                {
                    self.region_probe_config.record(StatusCode::NOT_MODIFIED);
                    return Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header("Access-Control-Allow-Origin", "*")
                        .header("Cache-Control", cache_control)
                        .header("ETag", published.etag.as_ref())
                        .body(BoxBody::new(
                            Full::new(Bytes::new())
                                .map_err(|never| match never {})
                                .boxed(),
                        ))
                        .unwrap();
                }

                self.region_probe_config.record(StatusCode::OK);
                Response::builder()
                    .status(StatusCode::OK)
                    .header("Access-Control-Allow-Origin", "*")
                    .header("Content-Type", "application/json")
                    .header("Cache-Control", cache_control)
                    .header("ETag", published.etag.as_ref())
                    .body(BoxBody::new(
                        Full::new(Bytes::copy_from_slice(published.body.as_ref()))
                            .map_err(|never| match never {})
                            .boxed(),
                    ))
                    .unwrap()
            }
        }
    }

    pub fn name_info_cache(&self) -> NameInfoCacheRef {
        self.name_info_cache.clone()
    }

    pub fn resolver(&self) -> SnResolverRef {
        self.resolver.clone()
    }

    pub fn did_resolver(&self) -> SnDidResolverRef {
        self.did_resolver.clone()
    }

    pub(crate) fn aicc_config(&self) -> &AiccConfigFile {
        &self.aicc_config
    }

    pub(crate) fn bns_proxy(&self) -> Option<Arc<SnBnsProxy>> {
        self.bns_proxy.clone()
    }

    /// 记下一次性 owner 声明的 jti，保留到 exp；已见过的返回 false。
    pub(crate) fn consume_owner_login_jti(&self, jti: &str, exp: u64, now: u64) -> bool {
        let mut seen = self
            .owner_login_jti
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        seen.retain(|_, expires_at| *expires_at >= now);
        if seen.contains_key(jti) {
            return false;
        }
        seen.insert(jti.to_string(), exp);
        true
    }

    pub(crate) fn pkx_txt_resolver(&self) -> &DnsTxtResolverRef {
        &self.pkx_txt_resolver
    }

    fn jwk_x_component(jwk: &jsonwebtoken::jwk::Jwk) -> Option<String> {
        match &jwk.algorithm {
            jsonwebtoken::jwk::AlgorithmParameters::OctetKeyPair(params) => Some(params.x.clone()),
            _ => None,
        }
    }

    /// ed25519 公钥 x 分量的合理性检查（base64url 无 padding 解码为 32 字节）。
    pub(crate) fn is_plausible_ed25519_x(value: &str) -> bool {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        URL_SAFE_NO_PAD
            .decode(value)
            .map(|bytes| bytes.len() == 32)
            .unwrap_or(false)
    }

    /// 计算 user_domain 绑定期望的 `PKX(sn_user.pkx)` 及其来源。
    ///
    /// 权威优先级：`did:bns:<username>` 链上 owner document / authority key →
    /// 本地 `users.public_key` 缓存 → 确定性 `sn-user:<username>` 标签（无
    /// owner key 的账号仍能证明「DNS owner 同意绑定到该 SN 账号」的意图）。
    ///
    /// BNS reader 已配置但暂不可达时返回 RemoteError（可重试），不静默回落
    /// 本地缓存，避免期望 PKX 随链路抖动来回变化。绑定流程不提供修改 PKX
    /// 的入口。
    pub(crate) async fn expected_user_domain_pkx(
        &self,
        username: &str,
        user: &crate::SNUserInfo,
    ) -> SnResult<(String, &'static str)> {
        match self.bns_owner_reader.resolve_owner(username).await {
            Ok(Some(owner)) => {
                if let Some(x) = owner
                    .owner_config
                    .as_ref()
                    .and_then(owner_key_from_config)
                    .as_ref()
                    .and_then(Self::jwk_x_component)
                {
                    return Ok((crate::pkx_value(x.as_str())?, "bns-owner-config"));
                }
                if let Some(x) = owner
                    .effective_owner
                    .as_deref()
                    .and_then(key_like_string_to_jwk)
                    .as_ref()
                    .and_then(Self::jwk_x_component)
                    .filter(|x| Self::is_plausible_ed25519_x(x.as_str()))
                {
                    return Ok((crate::pkx_value(x.as_str())?, "bns-effective-owner"));
                }
                // 链上存在该名字但没有可用的 ed25519 authority key（例如
                // ChainAccount owner 且 owner_config 无 key）→ 本地回落。
            }
            Ok(None) => {}
            Err(e) => {
                return Err(crate::sn_err!(
                    crate::SnErrorCode::RemoteError,
                    "resolve BNS owner for {} failed: {}",
                    username,
                    e
                ));
            }
        }

        if let Some(source) = crate::pkx_source_of(user.public_key.as_str()) {
            return Ok((format!("PKX({})", source), "local-public-key"));
        }

        Ok((format!("PKX(sn-user:{})", username), "sn-user-label"))
    }

    pub fn add_name_info_cache(
        &self,
        name: &str,
        record_type: RecordType,
        name_info: NameInfo,
        cache_ttl_secs: Option<u32>,
    ) {
        self.name_info_cache
            .add(name, record_type, name_info, cache_ttl_secs);
    }

    pub fn add_name_info_tombstone_cache(
        &self,
        name: &str,
        record_type: RecordType,
        cache_ttl_secs: Option<u32>,
    ) {
        self.name_info_cache
            .add_tombstone(name, record_type, cache_ttl_secs);
    }

    pub fn remove_name_info_cache(&self, name: &str, record_type: RecordType) {
        self.name_info_cache.remove(name, record_type);
        self.resolver.cache().remove_authoritative_name(name);
    }

    pub(crate) fn clear_authoritative_dns_cache(&self) {
        self.resolver.cache().clear();
    }

    fn bns_username_for_dns_query(&self, name: &str) -> Option<String> {
        let normalized = Self::normalize_query_name(name);
        if !normalized.contains('.') {
            return canonical_bns_name(normalized.as_str()).ok();
        }

        let resolver_config = self.resolver.config();
        for host in std::iter::once(resolver_config.server_host.as_str())
            .chain(resolver_config.aliases.iter().map(String::as_str))
        {
            let suffix = format!(".web3.{}", host);
            if let Some(prefix) = normalized.strip_suffix(suffix.as_str()) {
                return canonical_bns_name(prefix.rsplit('.').next()?).ok();
            }
        }
        None
    }

    fn bns_dns_cache_query_state(&self, name: &str) -> Option<BnsDnsCacheQueryState> {
        let username = self.bns_username_for_dns_query(name)?;
        let now = Instant::now();
        let states = self
            .bns_dns_cache_state
            .read()
            .unwrap_or_else(|err| err.into_inner());
        let state = states
            .get(username.as_str())
            .copied()
            .unwrap_or(BnsDnsCacheState {
                generation: 0,
                bypass_until: now,
            });
        Some(BnsDnsCacheQueryState {
            username,
            generation: state.generation,
            bypassed: state.bypass_until > now,
        })
    }

    fn update_bns_dns_cache_if_current(
        &self,
        query_state: Option<&BnsDnsCacheQueryState>,
        update: impl FnOnce(),
    ) -> bool {
        let Some(query_state) = query_state else {
            update();
            return true;
        };
        if query_state.bypassed {
            return false;
        }

        let now = Instant::now();
        let states = self
            .bns_dns_cache_state
            .read()
            .unwrap_or_else(|err| err.into_inner());
        let current = states.get(query_state.username.as_str()).copied();
        let current_generation = current.map(|state| state.generation).unwrap_or(0);
        let bypassed = current
            .map(|state| state.bypass_until > now)
            .unwrap_or(false);
        if current_generation != query_state.generation || bypassed {
            return false;
        }

        // Keep the generation read lock while writing the cache. Invalidation
        // takes the write lock before incrementing the generation and removing
        // entries, so an old in-flight resolver can never write after removal.
        update();
        true
    }

    /// BNS proxy 写投递成功后的本地 DNS 缓存失效（含 tombstone）。
    /// BNS receipt/submission 会早于 indexer 投影可见；失效后若立即重新缓存
    /// 旧投影，会把正常的秒级追赶窗口放大为 60 秒。因此对应 BNS name 在
    /// 一个最小缓存 TTL 内绕过缓存，只读取权威投影。
    pub(crate) fn invalidate_bns_name_dns_cache(&self, username: &str) {
        self.resolver.cache().clear();
        let username = Self::normalize_query_name(username);
        let now = Instant::now();
        let mut states = self
            .bns_dns_cache_state
            .write()
            .unwrap_or_else(|err| err.into_inner());
        let state = states.entry(username.clone()).or_insert(BnsDnsCacheState {
            generation: 0,
            bypass_until: now,
        });
        state.generation = state.generation.wrapping_add(1);
        state.bypass_until = now + Duration::from_secs(MIN_NAME_INFO_CACHE_TTL_SECS as u64);

        self.name_info_cache.remove_matching_names(|name| {
            self.bns_username_for_dns_query(name).as_deref() == Some(username.as_str())
        });

        let resolver_config = self.resolver.config();
        let mut names = vec![username.clone()];
        for host in std::iter::once(resolver_config.server_host.as_str())
            .chain(resolver_config.aliases.iter().map(String::as_str))
        {
            names.push(format!("{}.web3.{}", username, host));
            names.push(format!("{}.{}", username, host));
        }
        for name in names {
            let normalized = Self::normalize_query_name(name.as_str());
            for record_type in [RecordType::TXT, RecordType::A, RecordType::AAAA] {
                self.name_info_cache
                    .remove(normalized.as_str(), record_type);
            }
        }
        drop(states);
    }

    pub(crate) fn parse_name_record_type(record_type: &str) -> Option<RecordType> {
        match record_type.to_ascii_uppercase().as_str() {
            "A" => Some(RecordType::A),
            "AAAA" => Some(RecordType::AAAA),
            "TXT" => Some(RecordType::TXT),
            _ => None,
        }
    }

    fn collect_device_report_ips(ip: &str, description: &str) -> Vec<String> {
        let mut result = Vec::new();
        if let Some(ip) = parse_ip_or_socket_addr(ip) {
            result.push(ip.to_string());
        }

        let value = serde_json::from_str::<Value>(description).ok();
        let mut candidates = Vec::new();
        collect_device_report_ips_from_json(value.as_ref(), &mut candidates);
        for ip in candidates {
            let value = ip.to_string();
            if !result.contains(&value) {
                result.push(value);
            }
        }

        result
    }

    pub(crate) async fn upsert_device_online_state(
        &self,
        username: &str,
        device_name: &str,
        did: &str,
        ip: &str,
        description: &str,
        from_ip: Option<IpAddr>,
        extra_endpoints: Vec<SnDeviceEndpointUpdate>,
        report_seq: Option<u64>,
        ttl: Option<u64>,
    ) -> SnResult<()> {
        let role = if device_name == "ood1" {
            SnDeviceRole::Ood
        } else {
            SnDeviceRole::Normal
        };
        self.device_info_db
            .upsert_device_index(did, username, device_name, role)
            .await?;

        let mut reported_ips = Self::collect_device_report_ips(ip, description);
        let reported_ip = reported_ips.first().cloned();
        if reported_ip.is_some() {
            reported_ips.remove(0);
        }

        let endpoint = reported_ip.as_ref().map(|host| SnDeviceEndpointUpdate {
            endpoint_id: "device_report".to_string(),
            protocol: SnEndpointProtocol::Tcp,
            host: host.clone(),
            port: None,
            scope: SnEndpointScope::Public,
            priority: 100,
            source: SnEndpointSource::DeviceReport,
            expires_at: None,
        });
        let mut endpoints = endpoint.into_iter().collect::<Vec<_>>();
        endpoints.extend(extra_endpoints);

        self.device_info_db
            .update_device_state(SnDeviceStateUpdate {
                did: did.to_string(),
                reported_ip,
                reported_ips,
                from_ip: from_ip.map(|ip| ip.to_string()),
                nat_type: SnNatType::Unknown,
                endpoints,
                report_seq,
                ttl: ttl.unwrap_or(300),
                raw_report: serde_json::from_str::<Value>(description)
                    .ok()
                    .map(|_| description.to_string()),
            })
            .await
    }

    fn normalize_query_name(name: &str) -> String {
        name.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    // 辅助函数：检测字符串是否包含特殊字符
    pub(crate) fn contains_special_chars(s: &str) -> bool {
        s.chars()
            .any(|c| !c.is_alphanumeric() && !c.is_whitespace() && c != '_' && c != '-' && c != '.')
    }

    pub async fn check_active_code(&self, req: RPCRequest) -> Result<RPCResponse, RPCErrors> {
        let active_code = req.params.get("active_code");
        if active_code.is_none() {
            return Err(RPCErrors::ParseRequestError(
                "Invalid params, active_code is none".to_string(),
            ));
        }
        let active_code = active_code.unwrap().as_str();
        if active_code.is_none() {
            return Err(RPCErrors::ParseRequestError(
                "Invalid params, active_code is none".to_string(),
            ));
        }
        let active_code = active_code.unwrap();
        let ret = self.auth_db.check_active_code(active_code).await;
        if ret.is_err() {
            return Err(RPCErrors::ReasonError(ret.err().unwrap().to_string()));
        }
        let valid = ret.unwrap();
        let value = serde_json::to_value(SnCheckActiveCodeResp { valid })
            .map_err(|e| RPCErrors::ReasonError(e.to_string()))?;
        let resp = RPCResponse::create_by_req(RPCResult::Success(value), &req);
        return Ok(resp);
    }

    pub async fn clear_state_by_active_code(
        &self,
        req: RPCRequest,
    ) -> Result<RPCResponse, RPCErrors> {
        if req.params.get("active_code").is_some() {
            return Err(RPCErrors::ParseRequestError(
                "Invalid params, active_code is not allowed".to_string(),
            ));
        }

        let result = self
            .auth_db
            .clear_state_by_active_code(CLEAR_STATE_ACTIVE_CODE)
            .await
            .map_err(|e| {
                let err_str = e.to_string();
                warn!(
                    "Failed to clear state for activation code {}: {}",
                    CLEAR_STATE_ACTIVE_CODE, err_str
                );
                RPCErrors::ReasonError(err_str)
            })?;

        let resp = RPCResponse::create_by_req(
            RPCResult::Success(json!({
                "code": 0,
                "deleted_users": result.deleted_users,
                "activation_code_reset": result.activation_code_reset
            })),
            &req,
        );
        Ok(resp)
    }

    pub(crate) async fn handle_namespaced_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
    ) -> Result<RPCResponse, RPCErrors> {
        info!("sn server handle rpc call: {}", req.method);
        match req.method.as_str() {
            "auth.check_active_code" => {
                handle_auth(
                    self,
                    Self::rewrite_rpc_method(req, "check_active_code"),
                    Some(ip_from),
                )
                .await
            }
            "auth.check_username" => {
                handle_auth(
                    self,
                    Self::rewrite_rpc_method(req, "check_username"),
                    Some(ip_from),
                )
                .await
            }
            "auth.register" | "auth.login" | "auth.owner_login" | "auth.refresh"
            | "auth.logout" | "auth.me" => {
                let bare_method = req
                    .method
                    .strip_prefix("auth.")
                    .unwrap_or(req.method.as_str())
                    .to_string();
                handle_auth(
                    self,
                    Self::rewrite_rpc_method(req, bare_method.as_str()),
                    Some(ip_from),
                )
                .await
            }
            "user.get_profile" | "user.set_self_cert" => {
                let bare_method = req
                    .method
                    .strip_prefix("user.")
                    .unwrap_or(req.method.as_str())
                    .to_string();
                handle_user(self, Self::rewrite_rpc_method(req, bare_method.as_str())).await
            }
            "user.add_dns_record" => {
                handle_dns(self, Self::rewrite_rpc_method(req, "add_record")).await
            }
            "user.remove_dns_record" => {
                handle_dns(self, Self::rewrite_rpc_method(req, "remove_record")).await
            }
            "user.list_dns_records" => {
                handle_dns(self, Self::rewrite_rpc_method(req, "list_records")).await
            }
            "zone.get_info" => handle_zone(self, Self::rewrite_rpc_method(req, "get_info")).await,
            "domain.bind" | "domain.unbind" => {
                let bare_method = req
                    .method
                    .strip_prefix("domain.")
                    .unwrap_or(req.method.as_str())
                    .to_string();
                handle_domain(self, Self::rewrite_rpc_method(req, bare_method.as_str())).await
            }
            "device.register" => {
                handle_device(self, Self::rewrite_rpc_method(req, "register"), ip_from).await
            }
            "device.update" => {
                handle_device(self, Self::rewrite_rpc_method(req, "update"), ip_from).await
            }
            "device.get" => {
                handle_device(self, Self::rewrite_rpc_method(req, "get"), ip_from).await
            }
            "device.list" => {
                handle_device(self, Self::rewrite_rpc_method(req, "list"), ip_from).await
            }
            "deviceinfo.resolve_ood_by_hostname" => {
                handle_device(
                    self,
                    Self::rewrite_rpc_method(req, "resolve_ood_by_hostname"),
                    ip_from,
                )
                .await
            }
            "deviceinfo.resolve_ood_by_did" => {
                handle_device(
                    self,
                    Self::rewrite_rpc_method(req, "resolve_ood_by_did"),
                    ip_from,
                )
                .await
            }
            "bns.publish_dns_txt"
            | "bns.publish_document"
            | "bns.publish_relay_assignment"
            | "bns.register_name_bootstrap" => {
                let bare_method = req
                    .method
                    .strip_prefix("bns.")
                    .unwrap_or(req.method.as_str())
                    .to_string();
                handle_bns_proxy(self, Self::rewrite_rpc_method(req, bare_method.as_str())).await
            }
            "owner.remove_bound_zone" => handle_bns_proxy(self, req).await,
            "provider.profile" => handle_aicc(self, req).await,
            "admin.clear_state_by_active_code" => {
                self.clear_state_by_active_code(Self::rewrite_rpc_method(
                    req,
                    "clear_state_by_active_code",
                ))
                .await
            }
            _ => Err(RPCErrors::UnknownMethod(req.method)),
        }
    }

    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
    ) -> Result<RPCResponse, RPCErrors> {
        let canonical_method = Self::canonical_method_name(req.method.as_str());
        self.handle_namespaced_rpc_call(
            Self::rewrite_rpc_method(req, canonical_method.as_str()),
            ip_from,
        )
        .await
    }

    async fn handle_http_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
        path: SnRpcPath,
    ) -> Result<RPCResponse, RPCErrors> {
        let canonical_method = Self::canonical_method_name(req.method.as_str());
        if !Self::is_method_allowed_on_path(canonical_method.as_str(), path) {
            return Err(RPCErrors::UnknownMethod(format!(
                "{} is not available on {}",
                req.method,
                path.as_str()
            )));
        }

        let preferred_path = Self::preferred_rpc_path(canonical_method.as_str());
        if path == SnRpcPath::Root && preferred_path != SnRpcPath::Root {
            warn!(
                "sn rpc method {} hit compatibility path {}; prefer {}",
                canonical_method,
                path.as_str(),
                preferred_path.as_str()
            );
        }

        self.handle_namespaced_rpc_call(
            Self::rewrite_rpc_method(req, canonical_method.as_str()),
            ip_from,
        )
        .await
    }

    pub(crate) async fn resolve_ood_by_did(&self, did: &str) -> Result<OODInfo, RPCErrors> {
        if let Some(view) = self
            .device_info_db
            .get_device_state(did)
            .await
            .map_err(|e| RPCErrors::ReasonError(e.to_string()))?
        {
            let registered_did = view.did.clone();
            return self
                .ood_info_from_device_state(registered_did.as_str(), view)
                .await;
        }

        if let Some(key) = self.registered_device_key_from_did(did).await? {
            if let Some(view) = self
                .device_info_db
                .get_device_state_by_name(key.zone.as_str(), key.device_name.as_str())
                .await
                .map_err(|e| RPCErrors::ReasonError(e.to_string()))?
            {
                let registered_did = view.did.clone();
                return self
                    .ood_info_from_device_state(registered_did.as_str(), view)
                    .await;
            }
        }

        Err(RPCErrors::ParseRequestError(
            Self::registered_device_not_found(did),
        ))
    }

    async fn ood_info_from_device_state(
        &self,
        did_for_hostname: &str,
        view: crate::SnDeviceStateView,
    ) -> Result<OODInfo, RPCErrors> {
        let user = self
            .auth_db
            .get_user_info(view.zone.as_str())
            .await
            .map_err(|e| RPCErrors::ReasonError(e.to_string()))?;
        Ok(OODInfo {
            did_hostname: Self::did_hostname(did_for_hostname),
            canonical_device_id: Some(view.did.clone()),
            owner_id: view.zone,
            self_cert: user.map(|u| u.self_cert).unwrap_or(false),
            state: Self::device_state_to_ood_state(view.state),
        })
    }

    pub(crate) async fn registered_device_key_from_did(
        &self,
        did: &str,
    ) -> Result<Option<RegisteredDeviceKey>, RPCErrors> {
        let did = match DID::from_str(did) {
            Ok(did) => did,
            Err(_) => return Ok(None),
        };

        match did.method.as_str() {
            "bns" => {
                self.registered_device_key_from_bns_id(did.id.as_str())
                    .await
            }
            "web" => {
                self.registered_device_key_from_web_id(did.id.as_str())
                    .await
            }
            _ => Ok(None),
        }
    }

    async fn registered_device_key_from_bns_id(
        &self,
        id: &str,
    ) -> Result<Option<RegisteredDeviceKey>, RPCErrors> {
        let id = Self::normalize_did_name(id);
        let Some((device_name, zone_ref)) = id.split_once('.') else {
            return Ok(None);
        };
        if device_name.is_empty() || zone_ref.is_empty() {
            return Ok(None);
        }

        let zone = if zone_ref.contains('.') {
            let Some(user) = self
                .auth_db
                .get_user_by_domain(zone_ref)
                .await
                .map_err(|e| RPCErrors::ReasonError(e.to_string()))?
            else {
                return Ok(None);
            };
            let Some(username) = user.username else {
                return Ok(None);
            };
            username
        } else {
            zone_ref.to_string()
        };

        Ok(Self::registered_device_key(zone, device_name.to_string()))
    }

    async fn registered_device_key_from_web_id(
        &self,
        id: &str,
    ) -> Result<Option<RegisteredDeviceKey>, RPCErrors> {
        let id = Self::normalize_did_name(id);
        let Some(user) = self
            .auth_db
            .get_user_by_domain(id.as_str())
            .await
            .map_err(|e| RPCErrors::ReasonError(e.to_string()))?
        else {
            return Ok(None);
        };
        let Some(zone) = user.username else {
            return Ok(None);
        };
        let Some(user_domain) = user.user_domain else {
            return Ok(None);
        };
        let user_domain = Self::normalize_did_name(user_domain.as_str());
        if id == user_domain {
            return Ok(None);
        }

        let suffix = format!(".{}", user_domain);
        let Some(device_name) = id.strip_suffix(suffix.as_str()) else {
            return Ok(None);
        };

        Ok(Self::registered_device_key(zone, device_name.to_string()))
    }

    fn registered_device_key(zone: String, device_name: String) -> Option<RegisteredDeviceKey> {
        if zone.trim().is_empty() || device_name.trim().is_empty() {
            return None;
        }

        Some(RegisteredDeviceKey { zone, device_name })
    }

    fn normalize_did_name(value: &str) -> String {
        value.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    fn registered_device_not_found(did: &str) -> String {
        format!(
            "registered device not found for source_device_id={did}; \
             deviceinfo.resolve_ood_by_did checks the exact DID first, then for \
             did:bns:<device>.<zone> or did:web:<device>.<domain> checks the \
             registered device binding by zone and device_name. Prefer passing the \
             canonical did:dev device DID after registration; scoped BNS/Web device \
             DIDs are accepted as aliases. Verify SnDeviceInfoDB contains a registered \
             device index with the same public key, device name, and zone."
        )
    }

    fn did_hostname(did: &str) -> String {
        DID::from_str(did)
            .map(|did| did.to_host_name())
            .unwrap_or_else(|_| did.to_string())
    }

    fn device_state_to_ood_state(state: SnDeviceState) -> SnOodState {
        match state {
            SnDeviceState::Online => SnOodState::Active,
            SnDeviceState::Offline | SnDeviceState::Stale => SnOodState::Suspended,
            SnDeviceState::Blocked => SnOodState::Banned,
        }
    }

    pub(crate) async fn query_device_by_hostname(&self, req_host: &str) -> Option<OODInfo> {
        let Some(cache) = self.hostname_ood_cache.as_ref() else {
            return self.resolve_device_by_hostname(req_host).await;
        };
        let Ok(key) = SnResolver::normalize_hostname(req_host) else {
            return self.resolve_device_by_hostname(req_host).await;
        };
        cache
            .get_or_resolve(key.as_str(), || {
                let this = self.clone();
                let host = key.clone();
                async move { this.resolve_device_by_hostname(&host).await }
            })
            .await
    }

    async fn resolve_device_by_hostname(&self, req_host: &str) -> Option<OODInfo> {
        match self.resolver.resolve_gateway_by_hostname(req_host).await {
            Ok(gateway) => {
                let did_hostname = Self::did_hostname(&gateway.gateway_scoped_did);
                let state = gateway
                    .online
                    .as_ref()
                    .map(|online| Self::device_state_to_ood_state(online.state))
                    .unwrap_or(SnOodState::Active);
                return Some(OODInfo {
                    did_hostname,
                    canonical_device_id: Some(gateway.gateway_did),
                    owner_id: gateway.zone_name,
                    self_cert: gateway.self_cert,
                    state,
                });
            }
            Err(e) if e.kind() != SnResolverErrorKind::NotManaged => {
                warn!("sn_resolver hostname query failed for {}: {}", req_host, e);
            }
            Err(_) => {}
        }
        None
    }

    /// Resolver API §7.4: `501` + `historicalQuerySupported: false`, in the resolution envelope.
    fn historical_query_not_supported() -> http::Response<BoxBody<Bytes, ServerError>> {
        let body = serde_json::json!({
            "didResolutionMetadata": {"error": "historicalQueryNotSupported"},
            "didDocument": null,
            "didDocumentMetadata": {"buckyos": {"historicalQuerySupported": false}},
        });
        Response::builder()
            .status(StatusCode::NOT_IMPLEMENTED)
            .header("Access-Control-Allow-Origin", "*")
            .header("Content-Type", "application/json")
            .body(BoxBody::new(
                Full::new(Bytes::from(body.to_string()))
                    .map_err(|never| match never {})
                    .boxed(),
            ))
            .unwrap()
    }

    fn builder_error_http_response(
        status: StatusCode,
        msg: String,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        Ok(Response::builder()
            .status(status)
            .header("Access-Control-Allow-Origin", "*")
            .body(BoxBody::new(
                Full::new(Bytes::from(msg))
                    .map_err(|never| match never {})
                    .boxed(),
            ))
            .unwrap())
    }

    pub(crate) fn auth_db(&self) -> &SnAuthDBRef {
        &self.auth_db
    }

    pub(crate) fn device_info_db(&self) -> &SnDeviceInfoDBRef {
        &self.device_info_db
    }

    pub(crate) fn auth(&self) -> Arc<SnAuthManager> {
        self.auth.clone()
    }
}

#[async_trait]
impl QAServer for SNServer {
    async fn serve_question(&self, req: &serde_json::Value) -> ServerResult<serde_json::Value> {
        let rpc_request = qa_json_to_rpc_request(req);
        if rpc_request.is_err() {
            return Err(server_err!(
                ServerErrorCode::InvalidParam,
                "invalid request"
            ));
        }
        let rpc_request = rpc_request.unwrap();
        let rpc_response = self
            .handle_rpc_call(rpc_request, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
            .await;
        let rpc_response = match rpc_response {
            Ok(response) => response,
            Err(e) => {
                return Err(server_err!(
                    ServerErrorCode::ProcessChainError,
                    "failed to handle rpc call: {}",
                    e
                ))
            }
        };
        match rpc_response.result {
            RPCResult::Success(result) => {
                return Ok(result);
            }
            RPCResult::Failed(error) => {
                return Err(server_err!(
                    ServerErrorCode::ProcessChainError,
                    "failed to handle rpc call: {}",
                    error
                ));
            }
        }
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[async_trait]
impl NameServer for SNServer {
    fn id(&self) -> String {
        self.id.clone()
    }

    async fn query_dns(
        &self,
        name: &str,
        record_type: &str,
        _from_ip: Option<IpAddr>,
    ) -> ServerResult<DnsQueryResult> {
        match self
            .resolver
            .resolve_authoritative_dns_cached(name, record_type)
            .await
            .map_err(|error| error.to_server_error())?
        {
            SnAuthoritativeDnsResult::NotManaged => Err(server_err!(
                ServerErrorCode::NotFound,
                "{} is not in an authoritative SN zone",
                name
            )),
            SnAuthoritativeDnsResult::AuthoritativeAnswer {
                authority,
                resolution,
            } => Ok(DnsQueryResult::Answer {
                name_info: resolution.into_name_info(name),
                authority: Some(authority),
            }),
            SnAuthoritativeDnsResult::AuthoritativeNoData { authority } => {
                Ok(DnsQueryResult::AuthoritativeNoData { authority })
            }
            SnAuthoritativeDnsResult::AuthoritativeNxDomain { authority } => {
                Ok(DnsQueryResult::AuthoritativeNxDomain { authority })
            }
            SnAuthoritativeDnsResult::TemporaryFailure { cause } => {
                Ok(DnsQueryResult::TemporaryFailure { cause })
            }
        }
    }

    async fn query(
        &self,
        name: &str,
        record_type: Option<RecordType>,
        _from_ip: Option<IpAddr>,
    ) -> ServerResult<NameInfo> {
        debug!(
            "sn server process name query: {} record_type: {:?}",
            name, record_type
        );
        let record_type = record_type.unwrap_or_default();
        let req_real_name = Self::normalize_query_name(name);
        let user_dns_revision = self
            .resolver
            .poll_user_dns_changes()
            .await
            .map_err(|error| error.to_server_error())?;
        let previous_revision = self
            .user_dns_cache_revision
            .swap(user_dns_revision, Ordering::AcqRel);
        if previous_revision != user_dns_revision {
            self.name_info_cache.remove_matching_names(|_| true);
        }
        let bns_cache_state = self.bns_dns_cache_query_state(req_real_name.as_str());
        let bypass_bns_cache = crate::sn_resolver::is_user_dns_control_name(req_real_name.as_str())
            || bns_cache_state
                .as_ref()
                .map(|state| state.bypassed)
                .unwrap_or(false);

        if !bypass_bns_cache {
            match self
                .name_info_cache
                .query(req_real_name.as_str(), record_type)
            {
                Some(NameInfoCacheQueryResult::Hit(name_info)) => {
                    debug!(
                        "sn server name cache hit: {} record_type: {:?}",
                        req_real_name, record_type
                    );
                    return Ok(name_info);
                }
                Some(NameInfoCacheQueryResult::Tombstone) => {
                    debug!(
                        "sn server name cache tombstone hit: {} record_type: {:?}",
                        req_real_name, record_type
                    );
                    return Err(server_err!(
                        ServerErrorCode::NotFound,
                        "no address found for {}",
                        name.to_string()
                    ));
                }
                None => {}
            }
        } else {
            debug!(
                "sn server bypass BNS DNS cache while projection catches up: {} record_type: {:?}",
                req_real_name, record_type
            );
        }

        debug!(
            "sn server name cache miss: {} record_type: {:?}",
            req_real_name, record_type
        );
        match self
            .resolver
            .resolve_dns(req_real_name.as_str(), record_type)
            .await
        {
            Ok(resolution) => {
                let name_info = resolution.into_name_info(name);
                let cache_ttl_secs = name_info.ttl;
                if !bypass_bns_cache {
                    self.update_bns_dns_cache_if_current(bns_cache_state.as_ref(), || {
                        self.name_info_cache.add(
                            req_real_name.as_str(),
                            record_type,
                            name_info.clone(),
                            cache_ttl_secs,
                        );
                    });
                }
                Ok(name_info)
            }
            Err(e)
                if matches!(
                    e.kind(),
                    SnResolverErrorKind::NotManaged
                        | SnResolverErrorKind::NameNotFound
                        | SnResolverErrorKind::DocumentNotFound
                        | SnResolverErrorKind::DeviceNotFound
                ) =>
            {
                if !bypass_bns_cache {
                    self.update_bns_dns_cache_if_current(bns_cache_state.as_ref(), || {
                        self.name_info_cache.add_tombstone(
                            req_real_name.as_str(),
                            record_type,
                            None,
                        );
                    });
                }
                Err(server_err!(
                    ServerErrorCode::NotFound,
                    "no address found for {}",
                    name.to_string()
                ))
            }
            Err(e) => Err(e.to_server_error()),
        }
    }

    async fn query_did(
        &self,
        did: &DID,
        doc_type: Option<&str>,
        from_ip: Option<IpAddr>,
    ) -> ServerResult<EncodedDocument> {
        self.did_resolver
            .resolve(SnDidResolveRequest::new(
                did.clone(),
                normalize_sn_did_doc_type(doc_type),
                from_ip,
                SnDidResolverProfile::InternalZoneResolver,
            ))
            .await
            .map(|resolution| resolution.document)
            .map_err(|e| e.to_server_error())
    }
}

#[async_trait]
impl HttpServer for SNServer {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn http_version(&self) -> http::Version {
        http::Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }

    async fn serve_request(
        &self,
        request: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let path = request.uri().path().to_string();
        let internal_zone_resolver = is_internal_zone_resolver_ingress(&info);
        if internal_zone_resolver
            && (!path.starts_with(SN_DID_RESOLVER_ROUTE_PREFIX) || request.method() != Method::GET)
        {
            let status = if path.starts_with(SN_DID_RESOLVER_ROUTE_PREFIX) {
                StatusCode::METHOD_NOT_ALLOWED
            } else {
                StatusCode::NOT_FOUND
            };
            return Ok(Response::builder()
                .status(status)
                .body(BoxBody::new(
                    Full::new(Bytes::from_static(if status == StatusCode::NOT_FOUND {
                        b"Not Found"
                    } else {
                        b"Method Not Allowed"
                    }))
                    .map_err(|never| match never {})
                    .boxed(),
                ))
                .unwrap());
        }

        // Handle OPTIONS preflight request for CORS
        if request.method() == Method::OPTIONS {
            return Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header("Access-Control-Allow-Origin", "*")
                .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                .header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization",
                )
                .header("Access-Control-Max-Age", "86400")
                .body(BoxBody::new(
                    Full::new(Bytes::new()).map_err(|e| match e {}).boxed(),
                ))
                .unwrap());
        }

        if path == SN_REGION_PROBE_CONFIG_PATH {
            self.diagnose_region_probe_relay_namespaces().await;
            return Ok(self.region_probe_response(&request));
        }

        if path.starts_with(SN_DID_RESOLVER_ROUTE_PREFIX) && request.method() == Method::GET {
            let did_str = path
                .trim_start_matches(SN_DID_RESOLVER_ROUTE_PREFIX)
                .to_string();
            if did_str.is_empty() {
                return Err(server_err!(
                    ServerErrorCode::BadRequest,
                    "invalid did in path"
                ));
            }

            let mut doc_type: Option<String> = None;
            let query = request.uri().query().unwrap_or("");
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                if key == "type" {
                    doc_type = normalize_sn_did_doc_type(Some(value.as_ref()));
                }
            }
            let version = match SnDidVersionQuery::from_query(query) {
                Ok(version) => version,
                Err(reason) => {
                    return Self::builder_error_http_response(StatusCode::BAD_REQUEST, reason)
                }
            };

            let did = DID::from_str(did_str.as_str()).map_err(|e| {
                server_err!(
                    ServerErrorCode::BadRequest,
                    "invalid did '{}': {}",
                    did_str,
                    e
                )
            })?;

            let from_ip = get_request_client_ip(&request, &info);
            let accept = request
                .headers()
                .get(http::header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.to_string());

            let mut resolve_request = SnDidResolveRequest::new(
                did,
                doc_type,
                from_ip,
                if internal_zone_resolver {
                    SnDidResolverProfile::InternalZoneResolver
                } else {
                    SnDidResolverProfile::PublicSupplement
                },
            );
            resolve_request.accept = accept;
            resolve_request.version = version;
            let response_accept = resolve_request.accept.clone();
            let started_at = Instant::now();

            match self.did_resolver.resolve(resolve_request).await {
                Ok(resolution) => {
                    let status = resolution.status_code();
                    info!(
                        "SN DID resolver profile={:?} did={} doc_type={} status={} source={:?} latency_ms={}",
                        resolution.profile,
                        resolution.did,
                        resolution.doc_type,
                        resolution
                            .document_status
                            .map(|status| format!("{:?}", status).to_ascii_lowercase())
                            .unwrap_or_else(|| status.as_u16().to_string()),
                        resolution.source,
                        started_at.elapsed().as_millis(),
                    );
                    return Ok(Response::builder()
                        .status(status)
                        .header("Access-Control-Allow-Origin", "*")
                        .header(
                            "Content-Type",
                            resolution.content_type_for_accept(response_accept.as_deref()),
                        )
                        .body(BoxBody::new(
                            Full::new(Bytes::from(
                                resolution.body_for_accept(response_accept.as_deref()),
                            ))
                            .map_err(|never| match never {})
                            .boxed(),
                        ))
                        .unwrap());
                }
                Err(e) if e.kind() == SnResolverErrorKind::HistoricalQueryNotSupported => {
                    return Ok(Self::historical_query_not_supported());
                }
                Err(e) => {
                    let status = match e.kind() {
                        SnResolverErrorKind::NotManaged
                        | SnResolverErrorKind::NameNotFound
                        | SnResolverErrorKind::DocumentNotFound
                        | SnResolverErrorKind::DeviceNotFound => StatusCode::NOT_FOUND,
                        SnResolverErrorKind::InvalidHostname
                        | SnResolverErrorKind::InvalidDid
                        | SnResolverErrorKind::UnsupportedRecordType
                        | SnResolverErrorKind::UnsupportedDidMethod => StatusCode::BAD_REQUEST,
                        SnResolverErrorKind::HistoricalQueryNotSupported => {
                            StatusCode::NOT_IMPLEMENTED
                        }
                        SnResolverErrorKind::BackendUnavailable => {
                            StatusCode::INTERNAL_SERVER_ERROR
                        }
                    };
                    warn!(
                        "SN DID resolver profile={} status=unknown error_kind={:?} latency_ms={} error={}",
                        if internal_zone_resolver {
                            "internal_zone_resolver"
                        } else {
                            "public_supplement"
                        },
                        e.kind(),
                        started_at.elapsed().as_millis(),
                        e,
                    );
                    return Self::builder_error_http_response(status, e.to_string());
                }
            }
        }

        if request.method() != Method::POST {
            return Ok(Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .header("Access-Control-Allow-Origin", "*")
                .body(BoxBody::new(
                    Full::new(Bytes::from_static(b"Method Not Allowed"))
                        .map_err(|e| match e {})
                        .boxed(),
                ))
                .unwrap());
        }

        let rpc_path = match SnRpcPath::parse(&path) {
            Some(rpc_path) => rpc_path,
            None => {
                return Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("Access-Control-Allow-Origin", "*")
                    .body(BoxBody::new(
                        Full::new(Bytes::from_static(b"Not Found"))
                            .map_err(|e| match e {})
                            .boxed(),
                    ))
                    .unwrap());
            }
        };

        let client_ip = match get_request_client_ip(&request, &info) {
            Some(ip) => ip,
            None => {
                error!("Failed to get client ip");
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("Access-Control-Allow-Origin", "*")
                    .body(
                        BoxBody::new(Full::new(Bytes::from_static(b"Bad Request")))
                            .map_err(|e| match e {})
                            .boxed(),
                    )
                    .unwrap());
            }
        };

        if rpc_path == SnRpcPath::InternalRoot && !is_internal_rpc_client_allowed(client_ip) {
            warn!(
                "Rejected external request to SN internal RPC root from {}",
                client_ip
            );
            return Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(BoxBody::new(
                    Full::new(Bytes::from_static(b"Not Found"))
                        .map_err(|never| match never {})
                        .boxed(),
                ))
                .unwrap());
        }

        let body_bytes = match request.collect().await {
            Ok(data) => data.to_bytes(),
            Err(e) => {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("Access-Control-Allow-Origin", "*")
                    .body(
                        BoxBody::new(Full::new(Bytes::from(format!(
                            "Failed to read body: {:?}",
                            e
                        ))))
                        .map_err(|e| match e {})
                        .boxed(),
                    )
                    .unwrap());
            }
        };

        let body_str = match String::from_utf8(body_bytes.to_vec()) {
            Ok(s) => s,
            Err(e) => {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("Access-Control-Allow-Origin", "*")
                    .body(
                        BoxBody::new(Full::new(Bytes::from(format!(
                            "Failed to convert body to string: {}",
                            e
                        ))))
                        .map_err(|e| match e {})
                        .boxed(),
                    )
                    .unwrap());
            }
        };

        let rpc_request: RPCRequest = match serde_json::from_str(body_str.as_str()) {
            Ok(rpc_request) => rpc_request,
            Err(e) => {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("Access-Control-Allow-Origin", "*")
                    .body(
                        BoxBody::new(Full::new(Bytes::from(format!(
                            "Failed to parse request body to RPCRequest: {}",
                            e
                        ))))
                        .map_err(|e| match e {})
                        .boxed(),
                    )
                    .unwrap());
            }
        };

        info!("|==>recv kRPC req: method={}", rpc_request.method);

        let canonical_method = Self::canonical_method_name(rpc_request.method.as_str());
        let prefer_rpc_failed = canonical_method.contains('.');
        let rpc_seq = rpc_request.seq;
        let rpc_trace_id = rpc_request.trace_id.clone();
        let resp = match self
            .handle_http_rpc_call(rpc_request, client_ip, rpc_path)
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                if prefer_rpc_failed {
                    warn!("Failed to handle namespaced rpc call: {}", e);
                    RPCResponse {
                        result: RPCResult::Failed(e.to_string()),
                        seq: rpc_seq,
                        trace_id: rpc_trace_id,
                    }
                } else {
                    let msg = format!("Failed to handle rpc call: {}", e);
                    error!("{}", msg);
                    return Ok(Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .header("Access-Control-Allow-Origin", "*")
                        .body(
                            BoxBody::new(Full::new(Bytes::from(msg)))
                                .map_err(|e| match e {})
                                .boxed(),
                        )
                        .unwrap());
                }
            }
        };

        //parse resp to Response<Body>
        let response_builder = Response::builder()
            .header("Access-Control-Allow-Origin", "*")
            .header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            .header(
                "Access-Control-Allow-Headers",
                "Content-Type, Authorization",
            )
            .header("Access-Control-Max-Age", "86400");

        Ok(response_builder
            .body(BoxBody::new(
                Full::new(Bytes::from(serde_json::to_string(&resp).unwrap()))
                    .map_err(|never| match never {})
                    .boxed(),
            ))
            .unwrap())
    }
}

/// 远程 SN DB provider 配置。
///
/// HTTPS 沿用字符串 URL；HTTP 必须使用对象形式。对象缺省启用 kRPC S2S
/// Payload Protection，也可以通过 `transport_security: plaintext` 显式使用
/// 普通 JSON/HTTP 传输。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SnRemoteProviderConfig {
    Url(String),
    S2s(SnS2sRemoteProviderConfig),
}

impl SnRemoteProviderConfig {
    fn url(&self) -> &str {
        match self {
            Self::Url(url) => url,
            Self::S2s(config) => &config.url,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnS2sRemoteProviderConfig {
    pub url: String,
    /// HTTP provider 的传输安全策略。缺省保持现有行为，启用 S2S Payload v1；
    /// 显式设为 `plaintext` 时使用普通 JSON/HTTP 传输。
    #[serde(default)]
    pub transport_security: SnHttpTransportSecurity,
    pub remote_app_did: String,
    /// 远端 Ed25519 公钥的 Base64URL（无 padding）编码。
    pub remote_public_key: String,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnHttpTransportSecurity {
    Plaintext,
    #[default]
    S2sPayloadV1,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum ResolvedRemoteTransportSecurity {
    Plaintext,
    Tls,
    S2sPayloadV1,
}

/// 相对路径按网关主配置目录解析，与 `seed_path` / local DNS 文件一致。
pub fn resolve_config_file_path(config_path: &str) -> PathBuf {
    let path = Path::new(config_path);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        get_gateway_main_config_dir().join(path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SNServerConfig {
    pub id: String,
    #[doc(hidden)]
    #[serde(rename = "type", default, skip_serializing)]
    pub config_type: Option<String>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_jwt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pkx: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_jwt: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_data_dir: Option<String>,
    /// 匿名发布到 `/kapi/sn/region-probe-config.json` 的 schema v1 JSON 文件。
    /// 相对路径按网关主配置目录解析；未配置时该路径返回 404，文件无效时返回 503，
    /// 两种情况都不影响 `auth.register`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_probe_config_path: Option<String>,
    /// `/kapi/aicc` 的 `provider.profile` 使用的 AICC 分配文件，格式见 SN-API.md 第 11 节。
    /// 相对路径按网关主配置目录解析；改文件立即生效。未配置时所有用户都是 `ineligible`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aicc_config_path: Option<String>,
    /// C 类种子文件（sn_seed.yaml）路径；相对路径按网关主配置目录解析
    /// （与 local_dns 的 file_path 同语义）。文件缺失时跳过导入。
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed_path: Option<String>,
    #[serde(default)]
    pub bns_server_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bns_session_token: Option<String>,
    /// user_domain PKX proof 的外部 DoH resolver。默认 Google Public DNS
    /// `https://dns.google/dns-query`（RFC 8484 wire 格式）；URL path 以
    /// `/resolve` 结尾时按 dns.google JSON API 查询。只用于 `domain.bind`
    /// 的服务端 DNS TXT 校验，不影响 SN 自身解析。
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkx_doh_url: Option<String>,
    /// Relay 自动分配的有序规则、fallback 和可选 GeoIP XDB。
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_allocation: Option<RelayAllocationConfig>,
    /// 与 SN 同进程部署的一体化 relay。配置后启动器会幂等注册该节点，并为
    /// `seed_path` 中已存在但尚未分配 relay 的用户执行自动分配。
    ///
    /// assignment 是运行态数据，仍不写入 `sn_seed.yaml`。
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_relay_node: Option<RelayNodeRegistration>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sn_controller_kid: Option<String>,
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_controller_doc_types: Option<Vec<String>>,
    /// BNS proxy 写链配置（多 controller key + 白名单 operation）。
    /// 缺省时 SN 以 BNS 只读模式运行。
    #[serde(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bns_proxy: Option<SNBnsProxyConfig>,
    /// SN 作为 HTTP S2S 调用方使用的本地应用 DID。kRPC 根据该 DID
    /// 通过 DID Identity 默认目录自动加载 authentication 私钥。
    /// 仅使用本地存储或 HTTPS provider 时可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_db: Option<SnRemoteProviderConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_info_db: Option<SnRemoteProviderConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_path: Option<String>,
}

impl ServerConfig for SNServerConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn server_type(&self) -> String {
        "sn".to_string()
    }

    fn get_config_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

pub struct SnServerFactory;

#[derive(Clone)]
struct SnLocalS2sIdentity {
    service_did: DID,
    roots: IdentityRoots,
}

struct SnPinnedS2sPublicKeyProvider {
    remote_service_did: DID,
    remote_public_key: [u8; 32],
    token: ::kRPC::s2s::S2sProviderChangeToken,
}

impl SnPinnedS2sPublicKeyProvider {
    fn new(remote_service_did: DID, remote_public_key: [u8; 32]) -> Self {
        Self {
            remote_service_did,
            remote_public_key,
            token: ::kRPC::s2s::S2sProviderChangeToken::fixed(1),
        }
    }
}

impl ::kRPC::s2s::S2sPublicKeyProvider for SnPinnedS2sPublicKeyProvider {
    fn lookup(&self, target_did: &DID) -> ::kRPC::s2s::S2sResult<::kRPC::s2s::S2sProviderLookup> {
        let generation = self.token.generation();
        if target_did != &self.remote_service_did {
            return Ok(::kRPC::s2s::S2sProviderLookup::NotManaged { generation });
        }

        Ok(::kRPC::s2s::S2sProviderLookup::Managed {
            key: ::kRPC::s2s::S2sPeerPublicKey::new(self.remote_public_key, 1),
            generation,
        })
    }

    fn change_token(&self) -> ::kRPC::s2s::S2sProviderChangeToken {
        self.token.clone()
    }
}

impl SnServerFactory {
    pub fn new() -> Self {
        SnServerFactory
    }

    fn resolve_geoip_config(mut config: GeoIpResolverConfig) -> GeoIpResolverConfig {
        fn resolve(path: String) -> String {
            let path = PathBuf::from(path);
            if path.is_absolute() {
                path.to_string_lossy().to_string()
            } else {
                get_gateway_main_config_dir()
                    .join(path)
                    .to_string_lossy()
                    .to_string()
            }
        }

        config.ipv4_xdb_path = resolve(config.ipv4_xdb_path);
        config.ipv6_xdb_path = config.ipv6_xdb_path.map(resolve);
        config
    }

    async fn probe_bns_rpc(config: &SNServerConfig) -> ServerResult<(BnsRpcClient, BnsSystemInfo)> {
        Self::probe_bns_rpc_with_timeout(config, std::time::Duration::from_secs(5)).await
    }

    async fn probe_bns_rpc_with_timeout(
        config: &SNServerConfig,
        timeout: std::time::Duration,
    ) -> ServerResult<(BnsRpcClient, BnsSystemInfo)> {
        let bns_server_url = config.bns_server_url.trim();
        if bns_server_url.is_empty() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "bns_server_url is required"
            ));
        }
        let client =
            BnsRpcClient::new_bns_server_url(bns_server_url, config.bns_session_token.clone());
        let system_info = tokio::time::timeout(timeout, client.system_info())
            .await
            .map_err(|_| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "BNS RPC readiness probe timed out: {}",
                    bns_server_url
                )
            })?
            .map_err(|error| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "BNS RPC readiness probe failed for {}: {}",
                    bns_server_url,
                    error
                )
            })?;
        if !system_info.ready {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "BNS RPC is not ready: {}",
                bns_server_url
            ));
        }
        Ok((client, system_info))
    }

    fn sqlite_db_path(config: &SNServerConfig) -> String {
        config.db_path.clone().unwrap_or_else(|| {
            get_buckyos_service_data_dir("sn")
                .join("sn.sqlite3")
                .to_string_lossy()
                .to_string()
        })
    }

    fn validate_remote_provider(
        value: &Option<SnRemoteProviderConfig>,
        field: &str,
    ) -> ServerResult<()> {
        let Some(value) = value.as_ref() else {
            return Ok(());
        };
        if value.url().trim().is_empty() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "{} url cannot be empty",
                field
            ));
        }
        Self::resolve_remote_transport_security(value, field)?;
        Ok(())
    }

    fn resolve_remote_transport_security(
        provider: &SnRemoteProviderConfig,
        field: &str,
    ) -> ServerResult<ResolvedRemoteTransportSecurity> {
        let url = url::Url::parse(provider.url().trim()).map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid {} url {}: {}",
                field,
                provider.url(),
                error
            )
        })?;
        match url.scheme() {
            "https" => Ok(ResolvedRemoteTransportSecurity::Tls),
            "http" => match provider {
                SnRemoteProviderConfig::S2s(remote) => match remote.transport_security {
                    SnHttpTransportSecurity::Plaintext => {
                        Ok(ResolvedRemoteTransportSecurity::Plaintext)
                    }
                    SnHttpTransportSecurity::S2sPayloadV1 => {
                        Ok(ResolvedRemoteTransportSecurity::S2sPayloadV1)
                    }
                },
                SnRemoteProviderConfig::Url(_) => Err(server_err!(
                    ServerErrorCode::InvalidConfig,
                    "{} uses HTTP; configure it as an object with url, remote_app_did and remote_public_key",
                    field
                )),
            },
            scheme => Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "{} url scheme must be http or https, got {}",
                field,
                scheme
            )),
        }
    }

    fn validate_remote_providers(config: &SNServerConfig) -> ServerResult<()> {
        Self::validate_remote_provider(&config.auth_db, "auth_db")?;
        Self::validate_remote_provider(&config.device_info_db, "device_info_db")
    }

    fn parse_pinned_ed25519_public_key(
        value: &str,
        field: &str,
    ) -> ServerResult<[u8; 32]> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let decoded = URL_SAFE_NO_PAD.decode(value.trim()).map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "{} remote_public_key must be Base64URL without padding: {}",
                field,
                error
            )
        })?;
        decoded.try_into().map_err(|decoded: Vec<u8>| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "{} remote_public_key must decode to 32 bytes, got {}",
                field,
                decoded.len()
            )
        })
    }

    fn load_local_s2s_identity(
        app_did: Option<&str>,
        roots: IdentityRoots,
    ) -> ServerResult<SnLocalS2sIdentity> {
        let app_did = app_did
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "app_did is required for s2s_payload_v1 providers"
                )
            })?;
        let service_did = parse_canonical_did(app_did).map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid app_did {}: {}",
                app_did,
                error
            )
        })?;
        roots
            .load_local_default_ed25519_identity(&service_did)
            .map_err(|error| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "load S2S identity for app_did {} failed: {}",
                    app_did,
                    error
                )
            })?;
        Ok(SnLocalS2sIdentity { service_did, roots })
    }

    fn default_local_s2s_identity(
        app_did: Option<&str>,
    ) -> ServerResult<SnLocalS2sIdentity> {
        let roots = IdentityRoots::from_env_or_buckyos_root().map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "resolve DID Identity roots failed: {}",
                error
            )
        })?;
        Self::load_local_s2s_identity(app_did, roots)
    }

    async fn build_remote_krpc(
        provider: &SnRemoteProviderConfig,
        local_identity: Option<&SnLocalS2sIdentity>,
        normalize_tls_url: fn(&str) -> String,
        normalize_s2s_url: fn(&str) -> String,
        field: &str,
    ) -> ServerResult<Arc<kRPC>> {
        match Self::resolve_remote_transport_security(provider, field)? {
            ResolvedRemoteTransportSecurity::Tls => {
                let endpoint = normalize_tls_url(provider.url().trim());
                let client = kRPC::new_with_transport(
                    endpoint.as_str(),
                    None,
                    KrpcTransportSecurity::Tls,
                )
                .await
                .map_err(|error| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "create HTTPS {} client failed: {}",
                        field,
                        error
                    )
                })?;
                return Ok(Arc::new(client));
            }
            ResolvedRemoteTransportSecurity::Plaintext => {
                let endpoint = normalize_s2s_url(provider.url().trim());
                let client = kRPC::new_with_transport(
                    endpoint.as_str(),
                    None,
                    KrpcTransportSecurity::Plaintext,
                )
                .await
                .map_err(|error| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "create plaintext HTTP {} client failed: {}",
                        field,
                        error
                    )
                })?;
                return Ok(Arc::new(client));
            }
            ResolvedRemoteTransportSecurity::S2sPayloadV1 => {}
        }

        let SnRemoteProviderConfig::S2s(remote) = provider else {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "{} uses HTTP; configure it as an object with url, remote_app_did and remote_public_key",
                field
            ));
        };
        let endpoint = normalize_s2s_url(provider.url().trim());
        let local_identity = local_identity.ok_or_else(|| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "app_did is required for s2s_payload_v1 {}",
                field
            )
        })?;
        let remote_did = parse_canonical_did(remote.remote_app_did.trim()).map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid {} remote_app_did {}: {}",
                field,
                remote.remote_app_did,
                error
            )
        })?;
        let remote_public_key =
            Self::parse_pinned_ed25519_public_key(&remote.remote_public_key, field)?;
        let public_key_provider = Arc::new(SnPinnedS2sPublicKeyProvider::new(
            remote_did.clone(),
            remote_public_key,
        ));
        let runtime = ::kRPC::s2s::S2sRuntime::provider_only(
            local_identity.roots.clone(),
            public_key_provider,
        );
        let s2s_config =
            ::kRPC::s2s::S2sClientConfig::new(local_identity.service_did.clone(), remote_did)
                .with_runtime(runtime);
        let client = kRPC::new_with_transport(
            endpoint.as_str(),
            None,
            KrpcTransportSecurity::S2sPayloadV1(s2s_config),
        )
        .await
        .map_err(|error| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "create HTTP S2S {} client failed: {}",
                field,
                error
            )
        })?;
        Ok(Arc::new(client))
    }

    fn any_s2s_payload_provider(config: &SNServerConfig) -> ServerResult<bool> {
        for (provider, field) in [
            (&config.auth_db, "auth_db"),
            (&config.device_info_db, "device_info_db"),
        ] {
            if let Some(provider) = provider {
                if Self::resolve_remote_transport_security(provider, field)?
                    == ResolvedRemoteTransportSecurity::S2sPayloadV1
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn remote_db_url(value: &Option<SnRemoteProviderConfig>) -> Option<String> {
        value
            .as_ref()
            .map(|provider| provider.url().trim().to_string())
    }

    fn remote_db_urls(config: &SNServerConfig) -> ServerResult<(Option<String>, Option<String>)> {
        Self::validate_remote_providers(config)?;
        Ok((
            Self::remote_db_url(&config.auth_db),
            Self::remote_db_url(&config.device_info_db),
        ))
    }

    /// AuthDB provider 准入：contract/schema 严格同版（不支持新旧混跑），
    /// 未同步升级的 remote provider 在流量进入前被拒绝。
    fn ensure_auth_db_capabilities(capabilities: &crate::SnAuthDbCapabilities) -> ServerResult<()> {
        if capabilities.contract_version != crate::SN_AUTH_DB_CONTRACT_VERSION
            || capabilities.schema_version != crate::SN_AUTH_DB_SCHEMA_VERSION
            || !capabilities.user_dns_rrsets
            || !capabilities.user_dns_change_feed
        {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "incompatible AuthDB capability: expected contract {} / schema {} with user DNS RRsets/change feed, got {:?}",
                crate::SN_AUTH_DB_CONTRACT_VERSION,
                crate::SN_AUTH_DB_SCHEMA_VERSION,
                capabilities
            ));
        }
        Ok(())
    }

    /// 解析 BNS proxy controller key 配置。
    /// 返回 (key specs, require_user_asset_owner, allowed_operations)。
    fn resolve_bns_proxy_key_specs(
        proxy_config: &SNBnsProxyConfig,
    ) -> ServerResult<(
        Vec<SnBnsControllerKeySpec>,
        bool,
        HashSet<SnBnsProxyOperation>,
    )> {
        if proxy_config.controllers.is_empty() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "bns_proxy.controllers cannot be empty"
            ));
        }
        let mut specs = Vec::with_capacity(proxy_config.controllers.len());
        for key_config in &proxy_config.controllers {
            let private_key = key_config
                .load_private_key()
                .map_err(|e| server_err!(ServerErrorCode::InvalidConfig, "{}", e))?;
            specs.push(SnBnsControllerKeySpec {
                id: key_config.id.clone(),
                declared_address: key_config.address.clone(),
                private_key,
                weight: key_config.weight.unwrap_or(1),
            });
        }
        let allowed_operations = proxy_config
            .parse_allowed_operations()
            .map_err(|e| server_err!(ServerErrorCode::InvalidConfig, "{}", e))?;
        Ok((
            specs,
            proxy_config.require_user_asset_owner(),
            allowed_operations,
        ))
    }

    async fn build_bns_proxy(
        config: &SNServerConfig,
        db_path: &str,
        client: BnsRpcClient,
        system_info: &BnsSystemInfo,
    ) -> ServerResult<Option<Arc<SnBnsProxy>>> {
        let Some(proxy_config) = config.bns_proxy.as_ref() else {
            return Ok(None);
        };
        let evm_config = BnsEvmClientConfig::from_system_info(system_info);

        let (key_specs, require_user_asset_owner, allowed_operations) =
            Self::resolve_bns_proxy_key_specs(proxy_config)?;
        let mut allowed_operation_names = allowed_operations
            .iter()
            .map(|operation| operation.as_str())
            .collect::<Vec<_>>();
        allowed_operation_names.sort_unstable();
        info!(
            "initializing sn bns proxy: chain_id={} contract_address={} controllers={} \
             allowed_operations={:?} require_user_asset_owner={} tx_fee_mode={:?}",
            evm_config.chain_id,
            evm_config.contract_address,
            key_specs.len(),
            allowed_operation_names,
            require_user_asset_owner,
            proxy_config.tx_fee_mode,
        );
        let signer_vault = Arc::new(
            SnBnsTxSigner::new(&evm_config, allowed_operations.clone(), key_specs).map_err(
                |e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "create sn bns tx signer failed: {}",
                        e
                    )
                },
            )?,
        );

        let client: Arc<dyn BnsRpcApi> = Arc::new(client);
        let store = Arc::new(SqliteSnBnsWriteRequestStore::open(db_path).map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "open sn bns write request store failed: {}",
                e
            )
        })?);

        let mut controllers: Vec<SnBnsProxyController> = Vec::new();
        for info in signer_vault.controller_infos() {
            let key_manager =
                BoundControllerKeyManager::new(signer_vault.clone(), info.id.as_str()).map_err(
                    |e| {
                        server_err!(
                            ServerErrorCode::InvalidConfig,
                            "bind bns proxy controller `{}` failed: {}",
                            info.id,
                            e
                        )
                    },
                )?;
            let evm_controller = Arc::new(
                BnsEvmControllerClient::new_with_bns_server_submitter(
                    evm_config.clone(),
                    Arc::new(key_manager),
                    client.clone(),
                )
                .with_zero_fee_override(matches!(
                    proxy_config.tx_fee_mode,
                    crate::SnBnsTxFeeMode::Zero
                )),
            );
            let principal = Principal::chain_account(info.address_hex.clone());
            let mut controller_config = SnBnsControllerConfig::new(
                principal.clone(),
                config.sn_controller_kid.clone().unwrap_or_default(),
            );
            if let Some(doc_types) = config.allowed_controller_doc_types.clone() {
                controller_config.allowed_controller_doc_types = doc_types;
            }
            let controller = SnBnsController::new_evm(
                client.clone(),
                store.clone(),
                controller_config,
                evm_controller,
            )
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "create sn bns controller `{}` failed: {}",
                    info.id,
                    e
                )
            })?;
            info!(
                "sn bns controller initialized: controller_id={} controller_address={} \
                 weight={} chain_id={} contract_address={}",
                info.id,
                info.address_hex,
                info.weight,
                evm_config.chain_id,
                evm_config.contract_address,
            );
            controllers.push(SnBnsProxyController {
                id: info.id,
                address: info.address_hex,
                principal,
                weight: info.weight,
                controller: Arc::new(controller),
            });
        }

        if let Some(recovery_controller) = controllers.first() {
            match recovery_controller
                .controller
                .recover_inflight_requests()
                .await
            {
                Ok(report) => {
                    for failure in &report.failures {
                        error!(
                            "sn bns startup transaction recovery failed: request_id={} name={} \
                             tx_hash={} error_code={} error={}",
                            failure.request_id,
                            failure.name,
                            failure.tx_hash.as_deref().unwrap_or("-"),
                            failure.error_code,
                            failure.error_message,
                        );
                    }
                    info!(
                        "sn bns startup transaction recovery completed: scanned={} recovered={} \
                         failed={}",
                        report.scanned,
                        report.recovered,
                        report.failures.len(),
                    );
                }
                Err(error) => {
                    error!(
                        "scan in-flight sn bns transactions during startup failed; \
                         continuing without blocking SN services: {}",
                        error
                    );
                }
            }
        }

        let binding_store = SqliteSnBnsControllerBindingStore::new_by_path(db_path)
            .await
            .map_err(|e| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "open sn bns controller binding store failed: {}",
                    e
                )
            })?;
        binding_store.initialize_database().await.map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "initialize sn bns controller binding store failed: {}",
                e
            )
        })?;
        let bindings: SnBnsControllerBindingStoreRef = Arc::new(binding_store);

        let proxy = SnBnsProxy::new(
            controllers,
            bindings,
            allowed_operations,
            require_user_asset_owner,
        )
        .map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "create sn bns proxy failed: {}",
                e
            )
        })?;
        info!(
            "sn bns proxy enabled: controllers={:?} require_user_asset_owner={} tx_fee_mode={:?}",
            proxy.controller_addresses(),
            require_user_asset_owner,
            proxy_config.tx_fee_mode
        );
        Ok(Some(Arc::new(proxy)))
    }
}

#[async_trait::async_trait]
impl ServerFactory for SnServerFactory {
    async fn create(
        &self,
        config: Arc<dyn ServerConfig>,
        _context: Option<ServerContextRef>,
    ) -> ServerResult<Vec<Server>> {
        let config = config
            .as_any()
            .downcast_ref::<SNServerConfig>()
            .ok_or(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid SNServer config {}",
                config.server_type()
            ))?;

        let db_path = Self::sqlite_db_path(config);
        let (auth_db_url, _) = Self::remote_db_urls(config)?;
        if auth_db_url.is_some() && config.seed_path.is_some() {
            return Err(server_err!(
                ServerErrorCode::InvalidConfig,
                "seed_path cannot be used with remote auth_db; import seed data through the provider side"
            ));
        }
        let local_s2s_identity = if Self::any_s2s_payload_provider(config)? {
            Some(Self::default_local_s2s_identity(config.app_did.as_deref())?)
        } else {
            None
        };
        let auth_db_krpc = if let Some(provider) = config.auth_db.as_ref() {
            Some(
                Self::build_remote_krpc(
                    provider,
                    local_s2s_identity.as_ref(),
                    crate::normalize_sn_auth_db_url,
                    crate::normalize_sn_auth_db_s2s_url,
                    "auth_db",
                )
                .await?,
            )
        } else {
            None
        };
        let device_info_db_krpc = if let Some(provider) = config.device_info_db.as_ref() {
            Some(
                Self::build_remote_krpc(
                    provider,
                    local_s2s_identity.as_ref(),
                    crate::normalize_sn_device_info_db_url,
                    crate::normalize_sn_device_info_db_s2s_url,
                    "device_info_db",
                )
                .await?,
            )
        } else {
            None
        };
        let (bns_client, system_info) = Self::probe_bns_rpc(config).await?;
        let mut allocation_config = config.relay_allocation.clone().unwrap_or_default();
        allocation_config.geoip = allocation_config
            .geoip
            .take()
            .map(Self::resolve_geoip_config);
        let mut seed_users = Vec::new();

        let auth_db: SnAuthDBRef = if let (Some(provider), Some(krpc)) =
            (config.auth_db.as_ref(), auth_db_krpc)
        {
            info!("sn server uses remote auth_db provider: {}", provider.url());
            Arc::new(SnAuthDbClient::new_krpc(krpc))
        } else {
            let mut auth_db = SqliteSnAuthDB::new_by_path(db_path.as_str())
                .await
                .map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "open sn auth db failed: {}",
                        e
                    )
                })?
                .with_relay_allocation_config(allocation_config.clone());
            if let Some(geoip_config) = allocation_config.geoip.as_ref() {
                match XdbGeoIpResolver::new(geoip_config) {
                    Ok(resolver) => {
                        auth_db = auth_db.with_relay_geo_ip_resolver(Arc::new(resolver));
                        info!("sn AuthDB relay GeoIP resolver enabled");
                    }
                    Err(error) => {
                        warn!(
                            "sn AuthDB relay GeoIP resolver disabled after load failure: error_code={:?} error={}",
                            error.code(),
                            error.msg()
                        );
                    }
                }
            }
            auth_db.initialize_database().await.map_err(|e| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "initialize sn auth db failed: {}",
                    e
                )
            })?;

            // C 类种子幂等导入（ensure-exists）。文件缺失 → 跳过；解析/导入失败 →
            // 启动失败（坏种子不能静默）。语义见 sn_seed.rs 模块注释。
            if let Some(seed_path) = config.seed_path.as_deref() {
                let resolved = crate::resolve_sn_seed_path(seed_path);
                match crate::load_sn_seed_from_path(resolved.as_path()) {
                    Ok(None) => {
                        info!(
                            "sn seed config {} not found; skip seed import",
                            resolved.display()
                        );
                    }
                    Ok(Some(seed)) => {
                        let report = crate::import_sn_seed(&auth_db, &seed).await.map_err(|e| {
                            server_err!(
                                ServerErrorCode::InvalidConfig,
                                "import sn seed config {} failed: {}",
                                resolved.display(),
                                e
                            )
                        })?;
                        seed_users = seed
                            .users
                            .iter()
                            .map(|user| user.username.trim().to_string())
                            .collect();
                        info!("sn seed imported from {}: {}", resolved.display(), report);
                    }
                    Err(e) => {
                        return Err(server_err!(
                            ServerErrorCode::InvalidConfig,
                            "import sn seed config {} failed: {}",
                            resolved.display(),
                            e
                        ));
                    }
                }
            }
            Arc::new(auth_db)
        };
        if let Some(local_relay_node) = config.local_relay_node.as_ref() {
            let relay = auth_db
                .register_relay_node(local_relay_node.clone())
                .await
                .map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "register local relay node {} failed: {}",
                        local_relay_node.relay_id,
                        e
                    )
                })?;
            info!(
                "sn local relay node registered: relay_id={} relay_sn={} ips={:?}",
                relay.relay_id, relay.relay_sn, relay.ips
            );

            for username in seed_users {
                if !auth_db
                    .is_user_exist(username.as_str())
                    .await
                    .map_err(|e| {
                        server_err!(
                            ServerErrorCode::InvalidConfig,
                            "check seed user {} before relay allocation failed: {}",
                            username,
                            e
                        )
                    })?
                {
                    warn!(
                        "skip local relay allocation for seed user {} because the user was not imported",
                        username
                    );
                    continue;
                }
                let mut req = AllocateZoneRelayReq::new(username.clone());
                req.reason = "seed_bootstrap".to_string();
                let assignment = auth_db.allocate_zone_relay(req).await.map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "allocate local relay for seed user {} failed: {}",
                        username,
                        e
                    )
                })?;
                info!(
                    "sn seed user relay ready: zone={} relay_id={} relay_sn={} generation={}",
                    assignment.zone,
                    assignment.relay_id,
                    assignment.relay_sn,
                    assignment.generation
                );
            }
        }
        let capabilities = auth_db.capabilities().await.map_err(|e| {
            server_err!(
                ServerErrorCode::InvalidConfig,
                "AuthDB capability check failed: {}",
                e
            )
        })?;
        Self::ensure_auth_db_capabilities(&capabilities)?;

        let device_info_db: SnDeviceInfoDBRef = if let (Some(provider), Some(krpc)) =
            (config.device_info_db.as_ref(), device_info_db_krpc)
        {
            info!(
                "sn server uses remote device_info_db provider: {}",
                provider.url()
            );
            Arc::new(SnDeviceInfoDbClient::new_krpc(krpc))
        } else {
            let device_info_db = SqliteSnDeviceInfoDB::new_by_path(db_path.as_str())
                .await
                .map_err(|e| {
                    server_err!(
                        ServerErrorCode::InvalidConfig,
                        "open sn device info db failed: {}",
                        e
                    )
                })?;
            device_info_db.initialize_database().await.map_err(|e| {
                server_err!(
                    ServerErrorCode::InvalidConfig,
                    "initialize sn device info db failed: {}",
                    e
                )
            })?;
            Arc::new(device_info_db)
        };

        let bns_proxy =
            Self::build_bns_proxy(config, db_path.as_str(), bns_client.clone(), &system_info)
                .await?;

        let mut sn = SNServer::new(
            config.clone(),
            auth_db,
            device_info_db,
            bns_client,
            bns_proxy,
        )
        .await?;
        if config.auth_db.is_some() || config.device_info_db.is_some() {
            sn = sn.with_hostname_ood_cache(RevalidatingCache::new(
                HOSTNAME_OOD_FRESH_FOR,
                HOSTNAME_OOD_USABLE_FOR,
                HOSTNAME_OOD_CACHE_CAPACITY,
            ));
        }
        let sn = Arc::new(sn);
        Ok(vec![
            Server::NameServer(sn.clone()),
            Server::Http(sn.clone()),
            Server::QA(sn.clone()),
        ])
    }
}

#[cfg(test)]
#[path = "sn_server_tests.rs"]
mod tests;
