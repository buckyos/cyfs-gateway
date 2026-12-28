use super::*;
use crate::SnAuthDB;
use base64::Engine as _;
use bns_client::{
    BnsWriteOperation, BnsWriteRequestState, SnBnsWriteRequestRecord,
    SnBnsWriteRequestStore,
};
use buckyos_kit::init_logging;
use cyfs_gateway_lib::hyper_serve_http;
use std::time::SystemTime;
use tokio::net::{TcpListener, TcpStream};

const TEST_USER: &str = "testuser";
const TEST_ROOT_USER: &str = "testroot";
const TEST_LEGACY_USER: &str = "testlegacy";
const ANVIL_PRIVATE_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const ANVIL_ADDRESS: &str = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266";

fn ed25519_public_key(seed: [u8; 32]) -> [u8; 32] {
    use ring::signature::KeyPair as _;

    ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed)
        .unwrap()
        .public_key()
        .as_ref()
        .try_into()
        .unwrap()
}

fn write_s2s_identity(
    temp: &tempfile::TempDir,
    service_did: &DID,
    seed: [u8; 32],
) -> (IdentityRoots, [u8; 32]) {
    let roots = IdentityRoots::new(
        temp.path().join("local").join("identity"),
        temp.path().join("security"),
    );
    let public = ed25519_public_key(seed);
    let public_dir = roots.public_dir(&service_did.to_string()).unwrap();
    let security_dir = roots.security_dir(&service_did.to_string()).unwrap();
    std::fs::create_dir_all(&public_dir).unwrap();
    std::fs::create_dir_all(&security_dir).unwrap();
    std::fs::write(
        public_dir.join("did.json"),
        serde_json::to_vec_pretty(&json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://buckyos.ai/ns/did/v1"
            ],
            "id": service_did.to_string(),
            "verificationMethod": [{
                "id": "#main_key",
                "type": "JsonWebKey2020",
                "controller": service_did.to_string(),
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public)
                }
            }],
            "authentication": ["#main_key"],
            "service": [{
                "id": "#did-object",
                "type": "DIDObjectService",
                "serviceEndpoint": format!("https://{}/", service_did.to_raw_host_name()),
                "profile": "https://example.com/service-profile.json"
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
        0x04, 0x20,
    ];
    pkcs8.extend_from_slice(&seed);
    let key_path = security_dir.join("authentication.private.pem");
    std::fs::write(
        &key_path,
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(pkcs8)
        ),
    )
    .unwrap();
    (roots, public)
}

/// AuthDB provider 准入是严格同版比较：旧 contract/schema（如 v2）在流量
/// 进入前被拒绝，当前版本（contract 4 / schema 3）可启动。
#[test]
fn test_auth_db_capability_gate_rejects_stale_contract() {
    let current = crate::SnAuthDbCapabilities {
        contract_version: crate::SN_AUTH_DB_CONTRACT_VERSION,
        schema_version: crate::SN_AUTH_DB_SCHEMA_VERSION,
        user_dns_rrsets: true,
        user_dns_change_feed: true,
    };
    assert_eq!(crate::SN_AUTH_DB_CONTRACT_VERSION, 4);
    assert_eq!(crate::SN_AUTH_DB_SCHEMA_VERSION, 3);
    assert!(SnServerFactory::ensure_auth_db_capabilities(&current).is_ok());

    for stale in [
        crate::SnAuthDbCapabilities {
            contract_version: 3,
            ..current.clone()
        },
        crate::SnAuthDbCapabilities {
            schema_version: 2,
            ..current.clone()
        },
        crate::SnAuthDbCapabilities {
            user_dns_rrsets: false,
            ..current.clone()
        },
        crate::SnAuthDbCapabilities {
            user_dns_change_feed: false,
            ..current.clone()
        },
    ] {
        let error = SnServerFactory::ensure_auth_db_capabilities(&stale).unwrap_err();
        assert_eq!(error.code(), ServerErrorCode::InvalidConfig, "{stale:?}");
        assert!(
            error.to_string().contains("incompatible AuthDB capability"),
            "{stale:?} must be rejected"
        );
    }
}

fn test_relay_registration(relay_id: &str, relay_sn: &str) -> RelayNodeRegistration {
    RelayNodeRegistration {
        relay_id: relay_id.to_string(),
        relay_sn: relay_sn.to_string(),
        ips: [
            "192.0.2.80".parse().unwrap(),
            "2001:db8::80".parse().unwrap(),
        ],
        public_host: relay_sn.to_string(),
        http_endpoint: None,
        rtcp_endpoint: None,
        region: None,
        isp: None,
        tags: Vec::new(),
        capabilities: Vec::new(),
        status: None,
        capacity_score: Some(100),
    }
}

#[test]
fn internal_rpc_root_only_allows_loopback_clients() {
    assert!(is_internal_rpc_client_allowed("127.0.0.1".parse().unwrap()));
    assert!(is_internal_rpc_client_allowed("::1".parse().unwrap()));
    assert!(!is_internal_rpc_client_allowed(
        "10.0.0.10".parse().unwrap()
    ));
    assert!(!is_internal_rpc_client_allowed(
        "198.51.100.10".parse().unwrap()
    ));
}

fn test_bns_system_info() -> BnsSystemInfo {
    BnsSystemInfo {
        ready: true,
        chain_id: 31_337,
        contract_address: "0x2222222222222222222222222222222222222222".to_string(),
    }
}

fn test_bns_client() -> BnsRpcClient {
    let registry = Arc::new(
        bns_indexer::CentralizedBnsRegistry::new_legacy_state_machine(
            bns_indexer::SqliteBnsRegistryStore::open_memory().unwrap(),
        ),
    );
    BnsRpcClient::new_in_process(Arc::new(bns_indexer::CentralizedBnsIndexerHandler::new(
        registry,
    )))
}

/// RFC 8484 wire 格式的 mock DoH 端点：`domain.bind` 的外部 DNS proof
/// 在测试里通过 `pkx_doh_url` 指到这里；TXT 记录由测试用例动态发布，
/// 模拟「用户在传统 DNS 配置 PKX TXT」。
struct MockDohServer {
    records: std::sync::Mutex<std::collections::HashMap<String, Vec<String>>>,
}

impl MockDohServer {
    fn new() -> Self {
        Self {
            records: std::sync::Mutex::new(Default::default()),
        }
    }

    fn record_key(name: &str) -> String {
        name.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    fn set_txt(&self, name: &str, values: Vec<String>) {
        self.records
            .lock()
            .unwrap()
            .insert(Self::record_key(name), values);
    }

    fn remove_txt(&self, name: &str) {
        self.records
            .lock()
            .unwrap()
            .remove(Self::record_key(name).as_str());
    }
}

#[async_trait]
impl HttpServer for MockDohServer {
    async fn serve_request(
        &self,
        request: http::Request<BoxBody<Bytes, ServerError>>,
        _info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        use hickory_proto::rr::{rdata::TXT, RData, Record};

        let dns_param = request
            .uri()
            .query()
            .unwrap_or_default()
            .split('&')
            .find_map(|kv| kv.strip_prefix("dns="))
            .expect("mock doh expects RFC 8484 GET with dns param")
            .to_string();
        let raw = URL_SAFE_NO_PAD
            .decode(dns_param.as_bytes())
            .expect("decode dns param");
        let query_message = Message::from_vec(raw.as_slice()).expect("parse dns query message");
        let question = query_message
            .queries()
            .first()
            .cloned()
            .expect("dns query question");
        let name_key = Self::record_key(question.name().to_utf8().as_str());

        let mut response = Message::new();
        response
            .set_id(query_message.id())
            .set_message_type(MessageType::Response)
            .set_op_code(query_message.op_code())
            .set_recursion_desired(true)
            .set_recursion_available(true);
        response.add_query(question.clone());
        match self.records.lock().unwrap().get(name_key.as_str()) {
            Some(values) => {
                response.set_response_code(ResponseCode::NoError);
                for value in values {
                    response.add_answer(Record::from_rdata(
                        question.name().clone(),
                        60,
                        RData::TXT(TXT::new(vec![value.clone()])),
                    ));
                }
            }
            None => {
                response.set_response_code(ResponseCode::NXDomain);
            }
        }

        let body = response.to_vec().expect("encode dns response");
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/dns-message")
            .header("Content-Length", body.len())
            .body(
                Full::new(Bytes::from(body))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap())
    }

    fn id(&self) -> String {
        "mock-doh".to_string()
    }

    fn http_version(&self) -> http::Version {
        http::Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

/// 从 domain.bind 的 proof 失败错误里取出期望 pkx（错误 message 是
/// 含 pkx_record_name/pkx 的 JSON，即给用户的「挑战」信息）。
fn extract_pkx_from_proof_error(error: &str) -> String {
    let start = error.find('{').expect("proof error carries JSON payload");
    let end = error.rfind('}').expect("proof error carries JSON payload");
    let value: Value =
        serde_json::from_str(&error[start..=end]).expect("parse proof error JSON");
    assert_eq!(value["retryable"].as_bool(), Some(true));
    value["pkx"]
        .as_str()
        .expect("pkx in proof error")
        .to_string()
}

async fn spawn_test_http_server(http_server: Arc<dyn HttpServer>) -> SocketAddr {
    spawn_test_http_server_with_dst(http_server, None).await
}

async fn spawn_test_http_server_with_dst(
    http_server: Arc<dyn HttpServer>,
    dst_addr: Option<String>,
) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let http_server = http_server.clone();
            let stream_info = StreamInfo::new(addr.to_string()).with_dst_addr(dst_addr.clone());
            tokio::spawn(async move {
                let ret = hyper_serve_http(Box::new(stream), http_server, stream_info).await;
                if let Err(e) = ret {
                    warn!("hyper_serve_http returned error: {}", e);
                }
            });
        }
    });

    wait_for_tcp(addr).await;
    addr
}

#[test]
fn internal_zone_resolver_ingress_requires_exact_transport_destination() {
    for dst_addr in [
        None,
        Some("invalid"),
        Some("127.0.0.1:3181"),
        Some("[::1]:3180"),
    ] {
        let info = StreamInfo::new("127.0.0.1:12345".to_string())
            .with_dst_addr(dst_addr.map(ToString::to_string));
        assert!(!is_internal_zone_resolver_ingress(&info));
    }
    let info = StreamInfo::new("198.51.100.10:12345".to_string())
        .with_dst_addr(Some(INTERNAL_ZONE_RESOLVER_ADDR.to_string()));
    assert!(is_internal_zone_resolver_ingress(&info));
}

async fn wait_for_tcp(addr: SocketAddr) {
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("test HTTP server did not become ready at {}", addr);
        }
        tokio::time::sleep(tokio::time::Duration::from_millis(20)).await;
    }
}

#[derive(Clone, Copy, Debug)]
enum ReadinessServerMode {
    Ready,
    Timeout,
    Unauthorized,
    InvalidEnvelope,
}

struct ReadinessTestServer {
    mode: ReadinessServerMode,
    next_nonce: std::sync::atomic::AtomicU64,
}

impl ReadinessTestServer {
    fn new(mode: ReadinessServerMode) -> Self {
        Self {
            mode,
            next_nonce: std::sync::atomic::AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl RPCHandler for ReadinessTestServer {
    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        _ip_from: IpAddr,
    ) -> std::result::Result<RPCResponse, RPCErrors> {
        if matches!(self.mode, ReadinessServerMode::Timeout) {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let value = if matches!(self.mode, ReadinessServerMode::InvalidEnvelope) {
            json!({"unexpected": true})
        } else if req.method == bns_client::METHOD_PREPARE_TX {
            let nonce = self
                .next_nonce
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            serde_json::to_value(bns_client::BnsRpcEnvelope::success(
                bns_client::BnsPrepareTxResp {
                    nonce,
                    chain_id: 31_337,
                    contract_address: "0x2222222222222222222222222222222222222222".to_string(),
                    estimated_gas: 100_000,
                    gas_limit: 120_000,
                    max_fee_per_gas: 3_000_000_000,
                    max_priority_fee_per_gas: 1_000_000_000,
                },
            ))
            .unwrap()
        } else if req.method == bns_client::METHOD_SUBMIT_RAW_TX {
            serde_json::to_value(bns_client::BnsRpcEnvelope::success(
                bns_client::BnsSubmitRawTxResp {
                    tx_hash:
                        "0x4444444444444444444444444444444444444444444444444444444444444444"
                            .to_string(),
                },
            ))
            .unwrap()
        } else if req.method == bns_client::METHOD_QUERY_TX_STATE {
            serde_json::to_value(bns_client::BnsRpcEnvelope::success(
                bns_client::BnsTxState {
                    tx_hash:
                        "0x4444444444444444444444444444444444444444444444444444444444444444"
                            .to_string(),
                    state: bns_client::BnsTxExecutionState::Succeeded,
                    block_number: Some(1),
                    confirmations: 1,
                },
            ))
            .unwrap()
        } else if req.method != bns_client::METHOD_SYSTEM_INFO {
            serde_json::to_value(bns_client::BnsRpcEnvelope::<Value>::failure(
                bns_client::BnsClientError::registry("NAME_NOT_FOUND", "name not found"),
            ))
            .unwrap()
        } else {
            serde_json::to_value(bns_client::BnsRpcEnvelope::success(test_bns_system_info()))
                .unwrap()
        };
        Ok(RPCResponse::create_by_req(RPCResult::Success(value), &req))
    }
}

#[async_trait]
impl HttpServer for ReadinessTestServer {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        if matches!(self.mode, ReadinessServerMode::Unauthorized) {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(
                    Full::new(Bytes::from_static(b"unauthorized"))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap());
        }
        cyfs_gateway_lib::serve_http_by_rpc_handler(req, info, self).await
    }

    fn id(&self) -> String {
        "readiness-test".to_string()
    }

    fn http_version(&self) -> http::Version {
        http::Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

fn readiness_config(url: &str) -> SNServerConfig {
    serde_json::from_value(json!({
        "id": "readiness-test",
        "host": "sn.test",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "bns_server_url": url,
    }))
    .unwrap()
}

#[tokio::test]
async fn bns_rpc_readiness_is_a_hard_startup_dependency() {
    let missing = SnServerFactory::probe_bns_rpc_with_timeout(
        &readiness_config(""),
        std::time::Duration::from_millis(50),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(missing.contains("bns_server_url is required"), "{missing}");

    let refused_addr = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let refused = SnServerFactory::probe_bns_rpc_with_timeout(
        &readiness_config(format!("http://{refused_addr}").as_str()),
        std::time::Duration::from_millis(100),
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(refused.contains("readiness probe failed"), "{refused}");

    for (mode, expected) in [
        (ReadinessServerMode::Timeout, "timed out"),
        (ReadinessServerMode::Unauthorized, "readiness probe failed"),
        (
            ReadinessServerMode::InvalidEnvelope,
            "readiness probe failed",
        ),
    ] {
        let addr = spawn_test_http_server(Arc::new(ReadinessTestServer::new(mode))).await;
        let error = SnServerFactory::probe_bns_rpc_with_timeout(
            &readiness_config(format!("http://{addr}").as_str()),
            std::time::Duration::from_millis(50),
        )
        .await
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains(expected), "{mode:?}: {error}");
    }

    let addr = spawn_test_http_server(Arc::new(ReadinessTestServer::new(
        ReadinessServerMode::Ready,
    )))
    .await;
    let (_, info) = SnServerFactory::probe_bns_rpc_with_timeout(
        &readiness_config(format!("http://{addr}").as_str()),
        std::time::Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert!(info.ready);
    assert_eq!(info.chain_id, 31_337);
}

#[tokio::test]
async fn read_only_sn_starts_without_ip_and_remote_auth_rejects_seed() {
    let bns_addr = spawn_test_http_server(Arc::new(ReadinessTestServer::new(
        ReadinessServerMode::Ready,
    )))
    .await;
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let auth_db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
        .await
        .unwrap();
    auth_db.initialize_database().await.unwrap();
    auth_db
        .insert_activation_code("read-only-code")
        .await
        .unwrap();
    let base = json!({
        "id": "read-only",
        "host": "sn.test",
        "bns_server_url": format!("http://{}", bns_addr),
        "db_path": db.path().to_str().unwrap(),
        "auth_data_dir": auth_dir.path().to_str().unwrap()
    });
    let config: SNServerConfig = serde_json::from_value(base.clone()).unwrap();
    let servers = SnServerFactory::new()
        .create(Arc::new(config), None)
        .await
        .unwrap();
    assert_eq!(servers.len(), 3);
    let http_server = servers
        .iter()
        .find_map(|server| match server {
            Server::Http(server) => Some(server.clone()),
            _ => None,
        })
        .unwrap();
    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let register_error = kRPC::new(format!("{}/kapi/sn/auth", base_url).as_str(), None)
        .call(
            "auth.register",
            json!({
                "name": "readonlyuser",
                "email": "readonly@example.com",
                "pwd_hash": "12345678",
                "active_code": "read-only-code"
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(register_error.contains("[SN:1026:bns_proxy_unavailable]"));
    assert!(register_error.contains("BNS proxy is not configured"));
    assert!(!auth_db.is_user_exist("readonlyuser").await.unwrap());

    let write_error = kRPC::new(base_url.as_str(), None)
        .call(
            "bns.register_name_bootstrap",
            json!({
                "name": "readonlyuser",
                "asset_owner": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(write_error.contains("[SN:1026:bns_proxy_unavailable]"));
    assert!(write_error.contains("BNS proxy is not configured"));

    let mut remote_seed = base;
    remote_seed["auth_db"] = json!({
        "url": "http://auth-provider:8080",
        "remote_app_did": "did:web:sn-db.example",
        "remote_public_key": "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8"
    });
    remote_seed["seed_path"] = json!("sn_seed.yaml");
    let config: SNServerConfig = serde_json::from_value(remote_seed).unwrap();
    let error = SnServerFactory::new()
        .create(Arc::new(config), None)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("seed_path cannot be used with remote auth_db"));
}

#[tokio::test]
async fn local_relay_bootstrap_repairs_missing_seed_user_assignment() {
    let bns_addr = spawn_test_http_server(Arc::new(ReadinessTestServer::new(
        ReadinessServerMode::Ready,
    )))
    .await;
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let seed_dir = tempfile::tempdir().unwrap();
    let seed_path = seed_dir.path().join("sn_seed.yaml");
    let seed_yaml = r#"
users:
  - username: seedrelayuser
    email: seedrelayuser@example.com
    password: devtest-password
    owner_public_key: seed-relay-owner-key
"#;
    std::fs::write(seed_path.as_path(), seed_yaml).unwrap();

    // Reproduce an existing VM database: the seed user is present, but no
    // relay node or assignment was created by the old startup path.
    let auth_db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
        .await
        .unwrap();
    auth_db.initialize_database().await.unwrap();
    let seed = crate::load_sn_seed_from_path(seed_path.as_path())
        .unwrap()
        .unwrap();
    crate::import_sn_seed(&auth_db, &seed).await.unwrap();
    assert!(auth_db
        .get_zone_relay("seedrelayuser")
        .await
        .unwrap()
        .is_none());

    let config: SNServerConfig = serde_json::from_value(json!({
        "id": "local-relay-bootstrap",
        "host": "sn.test",
        "bns_server_url": format!("http://{}", bns_addr),
        "db_path": db.path().to_str().unwrap(),
        "auth_data_dir": auth_dir.path().to_str().unwrap(),
        "seed_path": seed_path.to_str().unwrap(),
        "local_relay_node": {
            "relay_id": "embedded-test",
            "relay_sn": "sn.test",
            "ips": ["192.0.2.10", "192.0.2.10"],
            "public_host": "sn.test",
            "http_endpoint": null,
            "rtcp_endpoint": null,
            "region": null,
            "isp": null,
            "tags": ["embedded"],
            "capabilities": ["http_relay", "rtcp_relay"],
            "status": "active",
            "capacity_score": 100
        }
    }))
    .unwrap();
    let servers = SnServerFactory::new()
        .create(Arc::new(config), None)
        .await
        .unwrap();
    assert_eq!(servers.len(), 3);

    let relay = auth_db
        .get_relay_node("embedded-test")
        .await
        .unwrap()
        .expect("local relay node");
    assert_eq!(relay.ips[0], relay.ips[1]);
    let assignment = auth_db
        .get_zone_relay("seedrelayuser")
        .await
        .unwrap()
        .expect("seed user relay assignment");
    assert_eq!(assignment.relay_id, "embedded-test");
    assert_eq!(assignment.relay_sn, "sn.test");
    assert_eq!(
        auth_db
            .get_zone_info("seedrelayuser")
            .await
            .unwrap()
            .unwrap()
            .relay_sn
            .as_deref(),
        Some("sn.test")
    );
}

#[test]
fn test_split_host_name() {
    let req_host = "home.lzc.web3.buckyos.io".to_string();
    let server_host = "web3.buckyos.io".to_string();
    let end_string = format!(".{}", server_host.as_str());
    if req_host.ends_with(&end_string) {
        let sub_name = req_host[0..req_host.len() - end_string.len()].to_string();
        //split sub_name by "."
        let subs: Vec<&str> = sub_name.split(".").collect();
        let username = subs.last();
        if username.is_none() {
            warn!("invalid username for sn tunnel selector {}", req_host);
            return;
        }
        let username = username.unwrap().to_string();
        assert_eq!(username, "lzc".to_string());
        println!("username: {}", username);
    }
}

#[test]
fn sn_config_accepts_converged_fields_and_optional_ip() {
    let config = json!({
        "id": "test",
        "type": "sn",
        "host": "buckyos.ai",
        "bns_server_url": "http://127.0.0.1:18080",
        "app_did": "did:web:sn.example",
        "auth_db": {
            "url": "http://auth-provider:8080",
            "remote_app_did": "did:web:auth-provider.example",
            "remote_public_key": "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8"
        },
        "device_info_db": "https://device-provider:8443",
        "db_path": "/var/lib/cyfs/sn.sqlite3"
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    assert!(config.ip.is_none());
    assert!(config.boot_jwt.is_none());
    assert!(config.owner_pkx.is_none());
    assert!(config.device_jwt.is_empty());
    assert!(config.local_relay_node.is_none());
    assert_eq!(config.bns_server_url, "http://127.0.0.1:18080");
    assert_eq!(config.app_did.as_deref(), Some("did:web:sn.example"));
    let SnRemoteProviderConfig::S2s(auth_db) = config.auth_db.as_ref().unwrap() else {
        panic!("HTTP auth_db must decode as an object provider");
    };
    assert_eq!(
        auth_db.transport_security,
        SnHttpTransportSecurity::S2sPayloadV1
    );
    assert_eq!(
        config.auth_db.as_ref().map(SnRemoteProviderConfig::url),
        Some("http://auth-provider:8080")
    );
    assert_eq!(
        config
            .device_info_db
            .as_ref()
            .map(SnRemoteProviderConfig::url),
        Some("https://device-provider:8443")
    );
    assert!(SNServer::parse_server_ip(None).unwrap().is_none());
    let invalid_ip = SNServer::parse_server_ip(Some("not-an-ip"))
        .err()
        .unwrap()
        .to_string();
    assert!(invalid_ip.contains("invalid SN server ip not-an-ip"));
}

#[test]
fn sn_config_bootstrap_fields_are_independent_and_not_stack_identity() {
    let base = json!({
        "id": "test",
        "host": "buckyos.ai",
        "bns_server_url": "http://127.0.0.1:18080"
    });
    for (field, value) in [
        ("boot_jwt", json!("boot")),
        ("owner_pkx", json!("owner")),
        ("device_jwt", json!(["device"])),
    ] {
        let mut value_with_field = base.clone();
        value_with_field[field] = value;
        let config: SNServerConfig = serde_json::from_value(value_with_field).unwrap();
        assert_eq!(
            config.boot_jwt.as_deref(),
            (field == "boot_jwt").then_some("boot")
        );
        assert_eq!(
            config.owner_pkx.as_deref(),
            (field == "owner_pkx").then_some("owner")
        );
        assert_eq!(
            config.device_jwt,
            if field == "device_jwt" {
                vec!["device".to_string()]
            } else {
                Vec::new()
            }
        );
    }

    let mut misplaced_identity = base;
    misplaced_identity["device_did"] = json!("did:web:sn.example");
    let error = serde_json::from_value::<SNServerConfig>(misplaced_identity)
        .unwrap_err()
        .to_string();
    assert!(error.contains("unknown field `device_did`"), "{error}");
}

#[test]
fn auth_and_device_backends_are_selected_independently() {
    for (auth_db, device_info_db) in [
        (None, None),
        (Some("https://auth:8443"), None),
        (None, Some("https://device:8443")),
        (
            Some("https://auth:8443"),
            Some("https://device:8443"),
        ),
    ] {
        let config: SNServerConfig = serde_json::from_value(json!({
            "id": "test",
            "host": "buckyos.ai",
            "boot_jwt": "",
            "owner_pkx": "",
            "device_jwt": [],
            "bns_server_url": "http://127.0.0.1:18080",
            "auth_db": auth_db,
            "device_info_db": device_info_db
        }))
        .unwrap();
        let selected = SnServerFactory::remote_db_urls(&config).unwrap();
        assert_eq!(selected.0.as_deref(), auth_db);
        assert_eq!(selected.1.as_deref(), device_info_db);
    }

    for (field, value) in [("auth_db", ""), ("device_info_db", "  ")] {
        let mut config = json!({
            "id": "test",
            "host": "buckyos.ai",
            "boot_jwt": "",
            "owner_pkx": "",
            "device_jwt": [],
            "bns_server_url": "http://127.0.0.1:18080"
        });
        config[field] = json!(value);
        let config: SNServerConfig = serde_json::from_value(config).unwrap();
        let error = SnServerFactory::remote_db_urls(&config)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains(&format!("{} url cannot be empty", field)));
    }
}

#[tokio::test]
async fn remote_provider_supports_tls_plaintext_and_identity_backed_http_s2s() {
    let https = SnRemoteProviderConfig::Url("https://provider.example".to_string());
    assert!(
        SnServerFactory::build_remote_krpc(
            &https,
            None,
            crate::normalize_sn_auth_db_url,
            crate::normalize_sn_auth_db_s2s_url,
            "auth_db",
        )
        .await
        .is_ok()
    );

    let insecure_http = SnRemoteProviderConfig::Url("http://provider.example".to_string());
    let error = SnServerFactory::build_remote_krpc(
        &insecure_http,
        None,
        crate::normalize_sn_auth_db_url,
        crate::normalize_sn_auth_db_s2s_url,
        "auth_db",
    )
    .await
    .err()
    .unwrap()
    .to_string();
    assert!(error.contains("configure it as an object"), "{error}");

    let temp = tempfile::tempdir().unwrap();
    let app_did = DID::new("web", "sn-api.example.com");
    let (roots, _) = write_s2s_identity(&temp, &app_did, [3u8; 32]);
    let local =
        SnServerFactory::load_local_s2s_identity(Some(&app_did.to_string()), roots).unwrap();
    let remote_public = ed25519_public_key([9u8; 32]);
    let http_plaintext = SnRemoteProviderConfig::S2s(SnS2sRemoteProviderConfig {
        url: "http://provider.example".to_string(),
        transport_security: SnHttpTransportSecurity::Plaintext,
        remote_app_did: "did:web:sn-db.example.com".to_string(),
        remote_public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(remote_public),
    });
    assert_eq!(
        SnServerFactory::resolve_remote_transport_security(&http_plaintext, "auth_db")
            .unwrap(),
        ResolvedRemoteTransportSecurity::Plaintext
    );
    assert!(
        SnServerFactory::build_remote_krpc(
            &http_plaintext,
            None,
            crate::normalize_sn_auth_db_url,
            crate::normalize_sn_auth_db_s2s_url,
            "auth_db",
        )
        .await
        .is_ok()
    );

    let http_s2s = SnRemoteProviderConfig::S2s(SnS2sRemoteProviderConfig {
        url: "http://provider.example".to_string(),
        transport_security: SnHttpTransportSecurity::default(),
        remote_app_did: "did:web:sn-db.example.com".to_string(),
        remote_public_key: base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(remote_public),
    });
    assert!(
        SnServerFactory::build_remote_krpc(
            &http_s2s,
            Some(&local),
            crate::normalize_sn_auth_db_url,
            crate::normalize_sn_auth_db_s2s_url,
            "auth_db",
        )
        .await
        .is_ok()
    );
}

#[test]
fn http_provider_transport_security_is_strictly_parsed() {
    let plaintext: SnRemoteProviderConfig = serde_json::from_value(json!({
        "url": "http://provider.example",
        "transport_security": "plaintext",
        "remote_app_did": "did:web:sn-db.example.com",
        "remote_public_key": "unused-for-plaintext"
    }))
    .unwrap();
    assert_eq!(
        SnServerFactory::resolve_remote_transport_security(&plaintext, "auth_db").unwrap(),
        ResolvedRemoteTransportSecurity::Plaintext
    );

    let invalid = serde_json::from_value::<SnRemoteProviderConfig>(json!({
        "url": "http://provider.example",
        "transport_security": "disabled",
        "remote_app_did": "did:web:sn-db.example.com",
        "remote_public_key": "unused"
    }));
    assert!(invalid.is_err());
}

#[test]
fn local_s2s_identity_requires_a_canonical_did() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(
        temp.path().join("local").join("identity"),
        temp.path().join("security"),
    );
    let missing = SnServerFactory::load_local_s2s_identity(None, roots.clone())
        .err()
        .unwrap()
        .to_string();
    assert!(missing.contains("app_did is required"), "{missing}");

    for app_did in [
        "example.com",
        "did:WEB:example.com",
        "did:web:example.com#main_key",
    ] {
        let error = SnServerFactory::load_local_s2s_identity(Some(app_did), roots.clone())
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("invalid app_did"), "{error}");
    }
}

#[tokio::test]
async fn sn_bns_proxy_config_builds_single_controller_proxy() {
    let db = tempfile::NamedTempFile::new().unwrap();
    let config = json!({
        "id": "test",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "bns_server_url": "http://127.0.0.1:18080",
        "bns_proxy": {
            "require_user_asset_owner": false,
            "tx_fee_mode": "zero",
            "controllers": [{
                "id": "default",
                "private_key": ANVIL_PRIVATE_KEY
            }]
        }
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    assert_eq!(
        config.bns_proxy.as_ref().unwrap().tx_fee_mode,
        crate::SnBnsTxFeeMode::Zero
    );
    let proxy = SnServerFactory::build_bns_proxy(
        &config,
        db.path().to_str().unwrap(),
        test_bns_client(),
        &test_bns_system_info(),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(
        proxy.controller_addresses(),
        vec![("default".to_string(), ANVIL_ADDRESS.to_string())]
    );
    assert!(!proxy.require_user_asset_owner());
    let binding = proxy.assign_controller_for_user("alice").await.unwrap();
    assert_eq!(binding.controller_id, "default");
    assert_eq!(binding.controller_address, ANVIL_ADDRESS);
}

#[tokio::test]
async fn sn_bns_proxy_startup_recovery_failure_does_not_block_proxy_build() {
    let db = tempfile::NamedTempFile::new().unwrap();
    let store = SqliteSnBnsWriteRequestStore::open(db.path()).unwrap();
    assert!(matches!(
        store
            .try_begin(SnBnsWriteRequestRecord {
                request_id: "startup-corrupt".to_string(),
                operation: BnsWriteOperation::RegisterName,
                name: "corrupt-user".to_string(),
                doc_type: None,
                payload_hash: "0xpayload".to_string(),
                state: BnsWriteRequestState::Sending,
                result_json: Some(json!({"persisted": true})),
                error_code: None,
                error_message: None,
                lease_owner: None,
                lease_expires_at: None,
                evm_chain_id: Some(31_337),
                evm_nonce: Some(7),
                evm_tx_hash: Some(format!("0x{:064x}", 7)),
                evm_raw_tx: Some("0x02corrupt".to_string()),
                created_at: 1,
                updated_at: 1,
            })
            .unwrap(),
        bns_client::SnBnsTryBeginResult::Acquired
    ));
    drop(store);

    let config: SNServerConfig = serde_json::from_value(json!({
        "id": "test",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "bns_server_url": "http://127.0.0.1:18080",
        "bns_proxy": {
            "controllers": [{
                "id": "default",
                "private_key": ANVIL_PRIVATE_KEY
            }]
        }
    }))
    .unwrap();

    let proxy = SnServerFactory::build_bns_proxy(
        &config,
        db.path().to_str().unwrap(),
        test_bns_client(),
        &test_bns_system_info(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(proxy.controller_count(), 1);
}

#[tokio::test]
async fn sn_bns_proxy_config_builds_multi_controller_proxy() {
    let db = tempfile::NamedTempFile::new().unwrap();
    let config = json!({
        "id": "test",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "bns_server_url": "http://127.0.0.1:18080",
        "bns_proxy": {
            "controllers": [
                {
                    "id": "controller-a",
                    "address": ANVIL_ADDRESS,
                    "private_key": ANVIL_PRIVATE_KEY
                },
                {
                    "id": "controller-b",
                    "private_key": "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
                }
            ],
            "allowed_operations": ["register_name_bootstrap", "publish_dns_txt"]
        }
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    assert_eq!(
        config.bns_proxy.as_ref().unwrap().tx_fee_mode,
        crate::SnBnsTxFeeMode::Dynamic
    );
    let proxy = SnServerFactory::build_bns_proxy(
        &config,
        db.path().to_str().unwrap(),
        test_bns_client(),
        &test_bns_system_info(),
    )
    .await
    .unwrap()
    .unwrap();

    assert_eq!(proxy.controller_count(), 2);
    // bns_proxy 配置块存在 → 生产默认：注册必须携带用户 asset_owner。
    assert!(proxy.require_user_asset_owner());
    assert!(proxy.allows(crate::SnBnsProxyOperation::PublishDnsTxt));
    assert!(!proxy.allows(crate::SnBnsProxyOperation::PublishRelayAssignment));
}

#[tokio::test]
async fn absent_bns_proxy_is_read_only_and_empty_controllers_are_invalid() {
    let db = tempfile::NamedTempFile::new().unwrap();
    let base = json!({
        "id": "test",
        "host": "buckyos.ai",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "bns_server_url": "http://127.0.0.1:18080"
    });
    let config: SNServerConfig = serde_json::from_value(base.clone()).unwrap();
    let proxy = SnServerFactory::build_bns_proxy(
        &config,
        db.path().to_str().unwrap(),
        test_bns_client(),
        &test_bns_system_info(),
    )
    .await
    .unwrap();
    assert!(proxy.is_none());
    assert_eq!(std::fs::metadata(db.path()).unwrap().len(), 0);

    let mut empty = base;
    empty["bns_proxy"] = json!({ "controllers": [] });
    let config: SNServerConfig = serde_json::from_value(empty).unwrap();
    let error = SnServerFactory::build_bns_proxy(
        &config,
        db.path().to_str().unwrap(),
        test_bns_client(),
        &test_bns_system_info(),
    )
    .await
    .err()
    .unwrap();
    assert!(error
        .to_string()
        .contains("bns_proxy.controllers cannot be empty"));
}

/// 模拟「链 + indexer 同步完成」的 EVM 提交器：直接把 TX 应用到
/// 内存 BNS 状态机（与 bns-client tests 的 ApplyingEvmSubmitter 同构）。
struct TestApplyingEvmSubmitter {
    registry: Arc<bns_indexer::CentralizedBnsRegistry<bns_indexer::SqliteBnsRegistryStore>>,
    next_nonce: std::sync::Mutex<u64>,
    fail_receipt_wait: bool,
}

impl TestApplyingEvmSubmitter {
    fn new(
        registry: Arc<bns_indexer::CentralizedBnsRegistry<bns_indexer::SqliteBnsRegistryStore>>,
        fail_receipt_wait: bool,
    ) -> Self {
        Self {
            registry,
            next_nonce: std::sync::Mutex::new(0),
            fail_receipt_wait,
        }
    }

    fn prepared(&self) -> bns_client::BnsEvmPreparedTx {
        let mut next_nonce = self.next_nonce.lock().unwrap();
        let nonce = *next_nonce;
        *next_nonce += 1;
        bns_client::BnsEvmPreparedTx {
            tx_hash: format!("0x{nonce:064x}"),
            raw_tx: format!("0x{nonce:02x}"),
            from: "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266".to_string(),
            nonce,
            chain_id: 31_337,
        }
    }
}

#[async_trait]
impl bns_client::SnBnsEvmSubmitter for TestApplyingEvmSubmitter {
    async fn prepare_register_name(
        &self,
        req: &bns_client::BnsRegisterNameReq,
    ) -> bns_client::BnsClientResult<bns_client::BnsEvmPreparedTx> {
        if req.authority_key_updates.is_empty()
            && req.semantic_owner_after_authority.is_none()
            && req.controller_policy.is_empty()
        {
            self.registry
                .register_name(
                    req.name.as_str(),
                    req.asset_owner.as_str(),
                    req.options.clone(),
                    req.initial_documents.clone(),
                    req.authority.clone(),
                    req.guard,
                )
                .map_err(bns_client::BnsClientError::from)?;
        } else {
            self.registry
                .bootstrap_name(
                    req.name.as_str(),
                    req.asset_owner.as_str(),
                    req.options.clone(),
                    req.initial_documents.clone(),
                    req.authority_key_updates.clone(),
                    req.semantic_owner_after_authority.clone(),
                    req.controller_policy.clone(),
                    req.controller_policy_hash.as_str(),
                    req.authority.clone(),
                    req.guard,
                )
                .map_err(bns_client::BnsClientError::from)?;
        }
        Ok(self.prepared())
    }

    async fn prepare_apply_mutations(
        &self,
        req: &bns_client::BnsApplyMutationsReq,
    ) -> bns_client::BnsClientResult<bns_client::BnsEvmPreparedTx> {
        self.registry
            .apply_mutations(
                req.name.as_str(),
                req.authority_key_updates.clone(),
                req.documents.clone(),
                req.owner_policy.clone(),
                req.authority.clone(),
                req.guard,
            )
            .map_err(bns_client::BnsClientError::from)?;
        Ok(self.prepared())
    }

    async fn prepare_publish_document(
        &self,
        req: &bns_client::BnsPublishDocumentReq,
    ) -> bns_client::BnsClientResult<bns_client::BnsEvmPreparedTx> {
        self.registry
            .publish_document(
                req.name.as_str(),
                req.update.clone(),
                req.authority.clone(),
                req.guard,
            )
            .map_err(bns_client::BnsClientError::from)?;
        Ok(self.prepared())
    }

    async fn submit_prepared(
        &self,
        prepared: &bns_client::BnsEvmPreparedTx,
    ) -> bns_client::BnsClientResult<bns_client::BnsEvmTxSubmission> {
        Ok(prepared.submission())
    }

    async fn wait_for_receipt(
        &self,
        tx_hash: &str,
        config: bns_client::BnsEvmReceiptWaitConfig,
    ) -> bns_client::BnsClientResult<bns_client::BnsEvmTxReceipt> {
        if self.fail_receipt_wait {
            return Err(bns_client::BnsClientError::Transport(format!(
                "timed out waiting for BNS EVM tx receipt {tx_hash}"
            )));
        }
        Ok(bns_client::BnsEvmTxReceipt {
            tx_hash: tx_hash.to_string(),
            status: Some(1),
            block_number: 1,
            confirmations: config.confirmations.max(1),
        })
    }
}

const PROXY_CONTROLLER_A: &str = "0xcccccccccccccccccccccccccccccccccccccc01";
const PROXY_CONTROLLER_B: &str = "0xcccccccccccccccccccccccccccccccccccccc02";
const PROXY_USER_OWNER: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// 构建带 in-process BNS 状态机的 SNServer + 双 controller proxy。
async fn build_sn_with_bns_proxy(
    db_path: &str,
    auth_dir: &std::path::Path,
    require_user_asset_owner: bool,
    fail_receipt_wait: bool,
) -> (
    Arc<SNServer>,
    Arc<bns_indexer::CentralizedBnsRegistry<bns_indexer::SqliteBnsRegistryStore>>,
) {
    build_sn_with_bns_proxy_and_region_config(
        db_path,
        auth_dir,
        require_user_asset_owner,
        fail_receipt_wait,
        None,
    )
    .await
}

async fn build_sn_with_bns_proxy_and_region_config(
    db_path: &str,
    auth_dir: &std::path::Path,
    require_user_asset_owner: bool,
    fail_receipt_wait: bool,
    region_probe_config_path: Option<&std::path::Path>,
) -> (
    Arc<SNServer>,
    Arc<bns_indexer::CentralizedBnsRegistry<bns_indexer::SqliteBnsRegistryStore>>,
) {
    let auth_db = SqliteSnAuthDB::new_by_path(db_path).await.unwrap();
    auth_db.initialize_database().await.unwrap();
    auth_db
        .insert_activation_code(CLEAR_STATE_ACTIVE_CODE)
        .await
        .unwrap();
    auth_db
        .insert_activation_code("bnsProxyCode2")
        .await
        .unwrap();
    let auth_db: SnAuthDBRef = Arc::new(auth_db);

    let device_info_db = SqliteSnDeviceInfoDB::new_by_path(db_path).await.unwrap();
    device_info_db.initialize_database().await.unwrap();
    let device_info_db: SnDeviceInfoDBRef = Arc::new(device_info_db);

    let registry = Arc::new(
        bns_indexer::CentralizedBnsRegistry::new_legacy_state_machine(
            bns_indexer::SqliteBnsRegistryStore::open_memory().unwrap(),
        ),
    );
    let submitter = Arc::new(TestApplyingEvmSubmitter::new(
        registry.clone(),
        fail_receipt_wait,
    ));
    let write_request_store = Arc::new(bns_client::MemorySnBnsWriteRequestStore::new());

    let handler: Arc<dyn BnsRpcApi> = Arc::new(bns_indexer::CentralizedBnsIndexerHandler::new(
        registry.clone(),
    ));
    let bns_client = BnsRpcClient::new_in_process(handler);
    let mut controllers = Vec::new();
    for (id, address) in [
        ("controller-a", PROXY_CONTROLLER_A),
        ("controller-b", PROXY_CONTROLLER_B),
    ] {
        let controller = SnBnsController::new_with_evm_submitter(
            Arc::new(bns_client.clone()),
            write_request_store.clone(),
            SnBnsControllerConfig::new(Principal::chain_account(address), ""),
            submitter.clone(),
        )
        .unwrap();
        controllers.push(crate::SnBnsProxyController {
            id: id.to_string(),
            address: address.to_string(),
            principal: Principal::chain_account(address),
            weight: 1,
            controller: Arc::new(controller),
        });
    }
    let proxy = crate::SnBnsProxy::new(
        controllers,
        Arc::new(crate::MemorySnBnsControllerBindingStore::new()),
        crate::SnBnsProxyOperation::all().into_iter().collect(),
        require_user_asset_owner,
    )
    .unwrap();

    let mut config = json!({
        "id": "test-bns-proxy",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "auth_data_dir": auth_dir.to_str().unwrap(),
    });
    if let Some(path) = region_probe_config_path {
        config["region_probe_config_path"] = json!(path.to_str().unwrap());
    }
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    let sn = Arc::new(
        SNServer::new(
            config,
            auth_db,
            device_info_db,
            bns_client,
            Some(Arc::new(proxy)),
        )
        .await
        .unwrap(),
    );
    (sn, registry)
}

#[tokio::test]
async fn owner_remove_bound_zone_rpc_verifies_jwt_cas_and_replay() {
    init_logging("sn", false);
    const USER: &str = "zoneunlinkrpcuser";
    const ZONE_A: &str = "did:web:zone-a.example";
    const ZONE_B: &str = "did:web:zone-b.example";
    const REQUEST_ID: &str = "remove-zone-a-through-rpc";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, registry) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false)
            .await;
    let http_server: Arc<dyn HttpServer> = sn;
    let http_addr = spawn_test_http_server(http_server).await;
    let auth_url = format!("http://{http_addr}/kapi/sn/auth");
    let bns_proxy_url = format!("http://{http_addr}/kapi/sn/bns-proxy");

    let registration = kRPC::new(auth_url.as_str(), None)
        .call(
            "auth.register",
            json!({
                "name": USER,
                "email": "zone-unlink-rpc@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
        .await
        .unwrap();
    let access_token = registration["access_token"].as_str().unwrap().to_string();

    let (owner_signing_key, owner_pkcs8) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_did = format!("did:bns:{USER}");
    let owner_document = json!({
        "id": owner_did,
        "iat": buckyos_kit::buckyos_get_unix_timestamp() + 60,
        "verificationMethod": [{
            "id": format!("did:bns:{USER}#owner-key"),
            "type": "JsonWebKey2020",
            "controller": format!("did:bns:{USER}"),
            "publicKeyJwk": owner_jwk
        }],
        "authentication": ["#owner-key"],
        "zone_binding_model_version": 2,
        "binded_zone_list": [ZONE_A, ZONE_B],
        "service": [{
            "id": format!("did:bns:{USER}#lastDoc"),
            "type": "DIDDoc",
            "serviceEndpoint": format!("https://zone-a.example/resolve/did:bns:{USER}")
        }]
    });
    kRPC::new(bns_proxy_url.as_str(), Some(access_token))
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-owner-before-zone-unlink",
                "name": USER,
                "doc_type": "owner",
                "document": owner_document
            }),
        )
        .await
        .unwrap();

    let source = registry.resolve_document(USER, "owner").unwrap();
    let source_document: Value =
        serde_json::from_slice(&source.document_state.document.inline_document).unwrap();
    let source_hash = bns_client::canonical_json_sha256(&source_document).unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some("#owner-key".to_string());
    let owner_authorization = jsonwebtoken::encode(
        &header,
        &json!({
            "sub": format!("did:bns:{USER}"),
            "aud": "sn-bns-proxy",
            "operation": "owner.remove_bound_zone",
            "name": USER,
            "zone_did": ZONE_A,
            "expected_owner_hash": source_hash,
            "request_id": REQUEST_ID,
            "iat": now,
            "exp": now + 300
        }),
        &jsonwebtoken::EncodingKey::from_ed_der(owner_pkcs8.as_slice()),
    )
    .unwrap();
    let request = json!({
        "name": USER,
        "zone_did": ZONE_A,
        "expected_owner_hash": source_hash,
        "request_id": REQUEST_ID,
        "owner_authorization": owner_authorization
    });

    let rpc = kRPC::new(bns_proxy_url.as_str(), None);
    let first = rpc
        .call("owner.remove_bound_zone", request.clone())
        .await
        .unwrap();
    assert_eq!(first["code"], 0);
    assert_eq!(first["operation"], "owner.remove_bound_zone");
    assert_eq!(first["source_owner_hash"], source_hash);
    assert_eq!(first["source_version"], source.document_state.version);
    assert_eq!(first["target_version"], source.document_state.version + 1);
    assert_eq!(first["reused"], false);

    let result = registry.resolve_document(USER, "owner").unwrap();
    let result_document: Value =
        serde_json::from_slice(&result.document_state.document.inline_document).unwrap();
    assert_eq!(result_document["binded_zone_list"], json!([ZONE_B]));
    assert_eq!(
        result_document["service"][0]["serviceEndpoint"],
        format!("https://zone-b.example/resolve/did:bns:{USER}")
    );
    assert_eq!(
        first["result_owner_hash"],
        bns_client::canonical_json_sha256(&result_document).unwrap()
    );

    let replay = rpc.call("owner.remove_bound_zone", request).await.unwrap();
    assert_eq!(replay["reused"], true);
    assert_eq!(replay["result_owner_hash"], first["result_owner_hash"]);
    assert_eq!(
        registry
            .resolve_document(USER, "owner")
            .unwrap()
            .document_state
            .version,
        result.document_state.version
    );
}

fn sha256_hex(value: &str) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(value.as_bytes()))
}

#[tokio::test]
async fn owner_login_rpc_resets_password_with_owner_signature() {
    init_logging("sn", false);
    const USER: &str = "ownerloginrpcuser";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _registry) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false).await;
    let auth_db = sn.auth_db().clone();
    let http_server: Arc<dyn HttpServer> = sn;
    let http_addr = spawn_test_http_server(http_server).await;
    let auth_url = format!("http://{http_addr}/kapi/sn/auth");
    let bns_proxy_url = format!("http://{http_addr}/kapi/sn/bns-proxy");
    let auth = kRPC::new(auth_url.as_str(), None);

    let registration = auth
        .call(
            "auth.register",
            json!({
                "name": USER,
                "email": "owner-login-rpc@example.com",
                "pwd_hash": "old-pwd-hash",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
        .await
        .unwrap();
    let access_token = registration["access_token"].as_str().unwrap().to_string();
    let old_refresh_token = registration["refresh_token"].as_str().unwrap().to_string();

    let (owner_signing_key, owner_pkcs8) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    kRPC::new(bns_proxy_url.as_str(), Some(access_token))
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-owner-before-owner-login",
                "name": USER,
                "doc_type": "owner",
                "document": {
                    "id": format!("did:bns:{USER}"),
                    "iat": buckyos_kit::buckyos_get_unix_timestamp() + 60,
                    "verificationMethod": [{
                        "id": format!("did:bns:{USER}#owner-key"),
                        "type": "JsonWebKey2020",
                        "controller": format!("did:bns:{USER}"),
                        "publicKeyJwk": owner_jwk
                    }],
                    "authentication": ["#owner-key"]
                }
            }),
        )
        .await
        .unwrap();

    let owner_key = jsonwebtoken::EncodingKey::from_ed_der(owner_pkcs8.as_slice());
    let (_, other_pkcs8) = generate_ed25519_key();
    let other_key = jsonwebtoken::EncodingKey::from_ed_der(other_pkcs8.as_slice());
    let jti_seq = std::sync::atomic::AtomicU64::new(0);
    let sign = |key: &jsonwebtoken::EncodingKey,
                pwd_hash: Option<&str>,
                mutate: &dyn Fn(&mut Value)| {
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({
            "sub": format!("did:bns:{USER}"),
            "aud": "sn",
            "operation": "auth.owner_login",
            "name": USER,
            "jti": format!("owner-login-{}", jti_seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst)),
            "iat": now,
            "exp": now + 300
        });
        if let Some(pwd_hash) = pwd_hash {
            claims["pwd_hash_sha256"] = json!(sha256_hex(pwd_hash));
        }
        mutate(&mut claims);
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("#owner-key".to_string());
        jsonwebtoken::encode(&header, &claims, key).unwrap()
    };
    let owner_login = |authorization: String, pwd_hash: Option<&str>| {
        let mut params = json!({ "name": USER, "owner_authorization": authorization });
        if let Some(pwd_hash) = pwd_hash {
            params["pwd_hash"] = json!(pwd_hash);
        }
        let auth = &auth;
        async move { auth.call("auth.owner_login", params).await }
    };
    let expect_owner_auth_error = |result: Result<Value, RPCErrors>, case: &str| {
        let error = result.expect_err(case).to_string();
        assert!(
            error.contains("[SN:1031:owner_authorization_failed]"),
            "{case}: {error}"
        );
    };

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expired: &dyn Fn(&mut Value) = &|c| {
        c["iat"] = json!(now - 900);
        c["exp"] = json!(now - 700);
    };
    let long_ttl: &dyn Fn(&mut Value) = &|c| c["exp"] = json!(now + 301);
    let wrong_aud: &dyn Fn(&mut Value) = &|c| c["aud"] = json!("sn-bns-proxy");
    let wrong_operation: &dyn Fn(&mut Value) = &|c| c["operation"] = json!("auth.login");
    for (case, mutate) in [
        ("expired", expired),
        ("ttl over 300", long_ttl),
        ("wrong aud", wrong_aud),
        ("wrong operation", wrong_operation),
    ] {
        expect_owner_auth_error(
            owner_login(
                sign(&owner_key, Some("new-pwd-hash"), mutate),
                Some("new-pwd-hash"),
            )
            .await,
            case,
        );
    }
    expect_owner_auth_error(
        owner_login(
            sign(&other_key, Some("new-pwd-hash"), &|_| {}),
            Some("new-pwd-hash"),
        )
        .await,
        "another key",
    );
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = Some("#another-key".to_string());
    let mismatched_kid = {
        let token = sign(&owner_key, None, &|_| {});
        let payload = token.split('.').nth(1).unwrap().to_string();
        let payload: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        jsonwebtoken::encode(&header, &payload, &owner_key).unwrap()
    };
    expect_owner_auth_error(owner_login(mismatched_kid, None).await, "kid mismatch");
    expect_owner_auth_error(
        owner_login(
            sign(&owner_key, Some("new-pwd-hash"), &|_| {}),
            Some("other-pwd-hash"),
        )
        .await,
        "pwd_hash digest mismatch",
    );
    assert!(
        owner_login(sign(&owner_key, Some("new-pwd-hash"), &|_| {}), None)
            .await
            .unwrap_err()
            .to_string()
            .contains("[SN:1000:invalid_params]")
    );
    assert!(
        owner_login(sign(&owner_key, None, &|_| {}), Some("new-pwd-hash"))
            .await
            .unwrap_err()
            .to_string()
            .contains("[SN:1000:invalid_params]")
    );
    auth.call(
        "auth.login",
        json!({ "name": USER, "pwd_hash": "old-pwd-hash" }),
    )
    .await
    .expect("failed claims must not change the password");

    // 密码没变：不吊销已有会话。
    let unchanged = owner_login(
        sign(&owner_key, Some("old-pwd-hash"), &|_| {}),
        Some("old-pwd-hash"),
    )
    .await
    .unwrap();
    assert!(!unchanged["access_token"].as_str().unwrap().is_empty());
    auth.call(
        "auth.refresh",
        json!({ "refresh_token": old_refresh_token }),
    )
    .await
    .expect("unchanged password keeps other sessions");

    // 改密码：旧密码失效、新密码可用、其他会话被吊销。
    let authorization = sign(&owner_key, Some("new-pwd-hash"), &|_| {});
    let reset = owner_login(authorization.clone(), Some("new-pwd-hash"))
        .await
        .unwrap();
    assert_eq!(reset["code"], 0);
    let reset_refresh = reset["refresh_token"].as_str().unwrap().to_string();
    assert!(auth
        .call(
            "auth.login",
            json!({ "name": USER, "pwd_hash": "old-pwd-hash" })
        )
        .await
        .unwrap_err()
        .to_string()
        .contains("[SN:1005:invalid_password]"));
    auth.call(
        "auth.login",
        json!({ "name": USER, "pwd_hash": "new-pwd-hash" }),
    )
    .await
    .unwrap();
    assert!(auth
        .call(
            "auth.refresh",
            json!({ "refresh_token": old_refresh_token })
        )
        .await
        .is_err());
    auth.call("auth.refresh", json!({ "refresh_token": reset_refresh }))
        .await
        .expect("session issued by owner_login survives its own reset");

    // 同一份声明不能用第二次。
    expect_owner_auth_error(
        owner_login(authorization, Some("new-pwd-hash")).await,
        "replay",
    );

    // 只登录不改密码。
    let login_only = owner_login(sign(&owner_key, None, &|_| {}), None)
        .await
        .unwrap();
    assert!(!login_only["access_token"].as_str().unwrap().is_empty());

    auth_db
        .set_user_state(USER, crate::UserState::Suspended)
        .await
        .unwrap();
    assert!(owner_login(sign(&owner_key, None, &|_| {}), None)
        .await
        .unwrap_err()
        .to_string()
        .contains("[SN:1022:user_not_activated]"));
}

fn test_region_probe_config(version: &str, include_eu: bool) -> Value {
    let now = chrono::Utc::now();
    let mut regions = vec![json!({
        "region_id": "us-west",
        "priority": 100,
        "probe_urls": [{
            "id": "us-west-a",
            "url": "https://a.us-west.probe.example/",
            "provider": "provider-a"
        }, {
            "id": "us-west-b",
            "url": "https://b.us-west.probe.example/",
            "provider": "provider-b"
        }]
    })];
    if include_eu {
        regions.push(json!({
            "region_id": "eu-central",
            "priority": 90,
            "probe_urls": [{
                "id": "eu-central-a",
                "url": "https://a.eu-central.probe.example/"
            }, {
                "id": "eu-central-b",
                "url": "https://b.eu-central.probe.example/"
            }]
        }));
    }
    json!({
        "schema_version": 1,
        "config_version": version,
        "generated_at": (now - chrono::Duration::minutes(1)).to_rfc3339(),
        "expires_at": (now + chrono::Duration::hours(1)).to_rfc3339(),
        "policy": {
            "probe_method": "tcp_connect",
            "samples_per_url": 2,
            "connect_timeout_ms": 1500,
            "round_timeout_ms": 3000,
            "max_concurrency": 8,
            "ip_family": "ipv4",
            "minimum_valid_urls": 2,
            "confident_ratio": 0.75,
            "cache_ttl_sec": 21600
        },
        "regions": regions
    })
}

#[tokio::test]
async fn region_probe_config_is_anonymous_cached_and_fail_open() {
    init_logging("sn", false);

    let unconfigured_db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let unconfigured_auth = tempfile::tempdir().unwrap();
    let (unconfigured, _) = build_sn_with_bns_proxy(
        unconfigured_db.path().to_str().unwrap(),
        unconfigured_auth.path(),
        false,
        false,
    )
    .await;
    let unconfigured_addr = spawn_test_http_server(unconfigured).await;
    let client = reqwest::Client::new();
    let unconfigured_response = client
        .get(format!(
            "http://{}{}",
            unconfigured_addr, SN_REGION_PROBE_CONFIG_PATH
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unconfigured_response.status(), StatusCode::NOT_FOUND);

    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("region-probe-config.json");
    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&test_region_probe_config("test-v1", false)).unwrap(),
    )
    .unwrap();
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _) = build_sn_with_bns_proxy_and_region_config(
        db.path().to_str().unwrap(),
        auth_dir.path(),
        false,
        false,
        Some(&config_path),
    )
    .await;
    let http_addr = spawn_test_http_server(sn).await;
    let base_url = format!("http://{}", http_addr);
    let config_url = format!("{}{}", base_url, SN_REGION_PROBE_CONFIG_PATH);

    let response = client.get(&config_url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(http::header::CONTENT_TYPE).unwrap(),
        "application/json"
    );
    assert_eq!(
        response.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "public, max-age=300"
    );
    assert!(response.headers().get(http::header::SET_COOKIE).is_none());
    let etag_v1 = response
        .headers()
        .get(http::header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let body: SnRegionProbeConfig = response.json().await.unwrap();
    assert_eq!(body.config_version, "test-v1");

    let not_modified = client
        .get(&config_url)
        .header(http::header::IF_NONE_MATCH, format!("W/{etag_v1}"))
        .send()
        .await
        .unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert!(not_modified.bytes().await.unwrap().is_empty());

    let wrong_method = client.post(&config_url).send().await.unwrap();
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&test_region_probe_config("test-v1", true)).unwrap(),
    )
    .unwrap();
    let stale_version = client.get(&config_url).send().await.unwrap();
    assert_eq!(stale_version.status(), StatusCode::SERVICE_UNAVAILABLE);

    std::fs::write(&config_path, b"{}").unwrap();
    let unavailable = client.get(&config_url).send().await.unwrap();
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        unavailable
            .headers()
            .get(http::header::CACHE_CONTROL)
            .unwrap(),
        "no-store"
    );

    // Region 配置损坏不影响注册主路径；没有 relay 时沿用既有 pending/fallback 语义。
    let register = kRPC::new(format!("{}/kapi/sn/auth", base_url).as_str(), None)
        .call(
            "auth.register",
            json!({
                "name": "regionconfiguser",
                "email": "region-config@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "region": "unknown-region"
            }),
        )
        .await
        .unwrap();
    assert_eq!(register["code"], 0);

    std::fs::write(
        &config_path,
        serde_json::to_vec_pretty(&test_region_probe_config("test-v2", true)).unwrap(),
    )
    .unwrap();
    let refreshed = client.get(&config_url).send().await.unwrap();
    assert_eq!(refreshed.status(), StatusCode::OK);
    assert_ne!(
        refreshed
            .headers()
            .get(http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap(),
        etag_v1
    );
    let refreshed_body: SnRegionProbeConfig = refreshed.json().await.unwrap();
    assert_eq!(refreshed_body.config_version, "test-v2");
    assert_eq!(refreshed_body.regions.len(), 2);
}

#[tokio::test]
async fn test_auth_register_assigns_relay_and_zone_info_reads_it_back() {
    init_logging("sn", false);
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false)
            .await;
    for (relay_id, relay_sn, region) in [
        ("relay-eu", "relay-eu.example", "eu"),
        ("relay-us", "relay-us.example", "us-west"),
    ] {
        sn.auth_db()
            .register_relay_node(crate::RelayNodeRegistration {
                relay_id: relay_id.to_string(),
                relay_sn: relay_sn.to_string(),
                ips: [
                    "192.0.2.10".parse().unwrap(),
                    "2001:db8::10".parse().unwrap(),
                ],
                public_host: relay_sn.to_string(),
                http_endpoint: Some(format!("https://{relay_sn}")),
                rtcp_endpoint: Some(format!("rtcp://{relay_sn}:443")),
                region: Some(region.to_string()),
                isp: None,
                tags: vec!["edge".to_string()],
                capabilities: vec!["rtcp_relay".to_string()],
                status: None,
                capacity_score: Some(100),
            })
            .await
            .unwrap();
    }

    let http_server: Arc<dyn HttpServer> = sn.clone();
    let http_addr = spawn_test_http_server(http_server).await;
    let auth_url = format!("http://{http_addr}/kapi/sn/auth");
    let auth_krpc = kRPC::new(auth_url.as_str(), None);

    let region_result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": "relayregionuser",
                "email": "relay-region@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER,
                "region": "US_WEST"
            }),
        )
        .await
        .unwrap();
    let region_token = region_result["access_token"].as_str().unwrap().to_string();
    let region_zone = kRPC::new(auth_url.as_str(), Some(region_token))
        .call("zone.get_info", json!({}))
        .await
        .unwrap();
    assert_eq!(region_zone["relay_sn"], "relay-us.example");
    let region_assignment = sn
        .auth_db()
        .get_zone_relay("relayregionuser")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(region_assignment.relay_sn, "relay-us.example");
    assert_eq!(region_assignment.source, crate::RelayAssignmentSource::Auto);

    // 未提供 region，实际连接源是 loopback，故稳定进入 fallback。客户端伪造的
    // source_ip 字段不属于 RegisterReq，不会传给调度器。
    let fallback_result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": "relayfallbackuser",
                "email": "relay-fallback@example.com",
                "pwd_hash": "12345678",
                "active_code": "bnsProxyCode2",
                "asset_owner": PROXY_USER_OWNER,
                "source_ip": "8.8.8.8"
            }),
        )
        .await
        .unwrap();
    let fallback_token = fallback_result["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let fallback_zone = kRPC::new(auth_url.as_str(), Some(fallback_token))
        .call("zone.get_info", json!({}))
        .await
        .unwrap();
    assert_eq!(fallback_zone["relay_sn"], "relay-eu.example");
    let fallback_assignment = sn
        .auth_db()
        .get_zone_relay("relayfallbackuser")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fallback_assignment.relay_sn, "relay-eu.example");
    assert_eq!(
        fallback_assignment.reason.as_deref(),
        Some("register;rule=fallback")
    );
}

#[tokio::test]
async fn test_sn_bns_proxy_rpc_paths() {
    init_logging("sn", false);
    const PROXY_USER: &str = "bnsproxyuser";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, registry) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false)
            .await;

    let http_server: Arc<dyn HttpServer> = sn.clone();
    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let bns_proxy_url = format!("{}/kapi/sn/bns-proxy", base_url);
    let internal_url = format!("{}/", base_url);

    // 同一 username、不同 email、未显式 request_id：两个请求都会生成
    // `sn:register:<username>`。入口 username 锁与 controller 原子幂等共同
    // 保证只有一个注册成功，另一个在产生第二笔链上写之前观察到用户已存在。
    const CONCURRENT_USER: &str = "bnsconcurrentuser";
    const CONCURRENT_ACTIVE_CODE: &str = "bnsConcurrentCode";
    sn.auth_db()
        .insert_activation_code(CONCURRENT_ACTIVE_CODE)
        .await
        .unwrap();
    let concurrent_a = kRPC::new(auth_url.as_str(), None);
    let concurrent_b = kRPC::new(auth_url.as_str(), None);
    let (first, second) = tokio::join!(
        concurrent_a.call(
            "auth.register",
            json!({
                "name": CONCURRENT_USER,
                "email": "bns-concurrent-a@example.com",
                "pwd_hash": "12345678",
                "active_code": CONCURRENT_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER
            }),
        ),
        concurrent_b.call(
            "auth.register",
            json!({
                "name": CONCURRENT_USER,
                "email": "bns-concurrent-b@example.com",
                "pwd_hash": "12345678",
                "active_code": CONCURRENT_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
    );
    assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    let duplicate_error = first.err().or_else(|| second.err()).unwrap().to_string();
    assert!(duplicate_error.contains("username_already_exists"));
    assert!(registry
        .query_name_state(CONCURRENT_USER)
        .unwrap()
        .is_some());

    // --- 生产模式：缺 asset_owner 注册失败，且不创建本地用户 ---
    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let missing_owner_err = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": PROXY_USER,
                "email": "proxy-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(missing_owner_err.contains("[SN:1000:invalid_params]"));
    assert!(missing_owner_err.contains("asset_owner is required"));

    let result = auth_krpc
        .call("auth.check_username", json!({ "name": PROXY_USER }))
        .await
        .unwrap();
    assert!(
        result["valid"].as_bool().unwrap(),
        "user must not be created when bns bootstrap is rejected"
    );

    // --- 带用户 asset_owner 注册成功，响应携带 BNS TX 信息 ---
    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": PROXY_USER,
                "email": "proxy-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER,
                "initial_documents": {
                    "dns_txt": [ { "ttl": 600, "value": "pkx=bootstrap" } ]
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert!(!result["need_bind_owner_key"].as_bool().unwrap());
    let access_token = result["access_token"].as_str().unwrap().to_string();
    let bns = result["bns"].as_object().unwrap();
    assert_eq!(bns["status"].as_str().unwrap(), "confirmed");
    assert_eq!(
        bns["operation"].as_str().unwrap(),
        "register_name_bootstrap"
    );
    assert_eq!(bns["asset_owner"].as_str().unwrap(), PROXY_USER_OWNER);
    assert!(bns["tx_hash"].as_str().unwrap().starts_with("0x"));
    assert!(bns["raw_tx"].as_str().unwrap().starts_with("0x"));
    assert!(bns["nonce"].is_u64());
    assert_eq!(bns["chain_id"].as_u64().unwrap(), 31_337);
    let bound_controller = bns["controller_address"].as_str().unwrap().to_string();
    assert!(
        bound_controller == PROXY_CONTROLLER_A || bound_controller == PROXY_CONTROLLER_B,
        "controller_address must come from SN-side binding"
    );

    // 链上（状态机）验证：assetOwner 是用户地址，绑定 controller 可写 dns_txt。
    let owner = sn
        .bns_proxy()
        .unwrap()
        .controller_for_user(PROXY_USER)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owner.controller_address, bound_controller);

    // --- publish_dns_txt：token + 本人 name → submitted ---
    let bns_krpc = kRPC::new(bns_proxy_url.as_str(), Some(access_token.clone()));
    let result = bns_krpc
        .call(
            "bns.publish_dns_txt",
            json!({
                "name": PROXY_USER,
                "mode": "add",
                "ttl": 300,
                "value": "pkx=updated"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["status"].as_str().unwrap(), "submitted");
    assert_eq!(result["doc_type"].as_str().unwrap(), "dns_txt");
    assert_eq!(
        result["controller_address"].as_str().unwrap(),
        bound_controller
    );
    assert!(result["tx_hash"].as_str().unwrap().starts_with("0x"));
    // 响应不等待 receipt：没有 receipt 字段，document_version 是预期版本。
    assert_eq!(result["document_version"].as_u64().unwrap(), 2);

    // --- publish_document：注册后可独立补发任意内容型 document ---
    let result = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-zone-1",
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": { "oods": ["ood1"] }
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["operation"].as_str().unwrap(), "publish_document");
    assert_eq!(result["doc_type"].as_str().unwrap(), "zone");
    assert_eq!(result["document_version"].as_u64().unwrap(), 1);
    let projected_zone = registry.resolve_document(PROXY_USER, "zone").unwrap();
    let projected_zone: serde_json::Value =
        serde_json::from_slice(&projected_zone.document_state.document.inline_document)
            .unwrap();
    assert_eq!(projected_zone["oods"], json!(["ood1"]));

    let zone_jwt = "eyJhbGciOiJFZERTQSJ9.eyJpZCI6ImRpZDpibnM6cHJveHl1c2VyIn0.signature";
    let jwt_result = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-zone-jwt-2",
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": zone_jwt
            }),
        )
        .await
        .unwrap();
    assert_eq!(jwt_result["document_version"].as_u64().unwrap(), 2);
    let projected_zone_jwt = registry.resolve_document(PROXY_USER, "zone").unwrap();
    assert_eq!(
        projected_zone_jwt.document_state.document.inline_document,
        zone_jwt.as_bytes()
    );

    let reused = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-zone-jwt-2",
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": zone_jwt
            }),
        )
        .await
        .unwrap();
    assert!(reused["reused"].as_bool().unwrap());

    let idempotency_error = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-zone-jwt-2",
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": "eyJhbGciOiJFZERTQSJ9.eyJpZCI6ImRpZDp3ZWI6ZXhhbXBsZS5jb20ifQ.signature"
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(idempotency_error.contains("idempotency"));

    for invalid_document in [json!(["not", "allowed"]), json!(42), json!(true)] {
        let error = bns_krpc
            .call(
                "bns.publish_document",
                json!({
                    "name": PROXY_USER,
                    "doc_type": "zone",
                    "document": invalid_document
                }),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("[SN:1000:invalid_params]"));
    }

    let owner_jwt_error = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": PROXY_USER,
                "doc_type": "owner",
                "document": zone_jwt
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(owner_jwt_error.contains("owner document must be a JSON object"));

    let oversized_jwt = format!("header.{}.signature", "x".repeat(4096));
    let oversized_error = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": oversized_jwt
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(oversized_error.contains("max 4096"));

    // owner 首次补身份字段允许；保持身份字段时其它内容可改；换 key 拒绝且不落 TX。
    let owner_key = json!({"kty":"OKP","crv":"Ed25519","x":"proxy-user-key"});
    let first_owner = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-owner-key-1",
                "name": PROXY_USER,
                "doc_type": "owner",
                "document": { "name": PROXY_USER, "public_key": owner_key.clone() }
            }),
        )
        .await
        .unwrap();
    assert_eq!(first_owner["document_version"].as_u64().unwrap(), 2);
    let owner_content = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-owner-content-2",
                "name": PROXY_USER,
                "doc_type": "owner",
                "document": {
                    "name": PROXY_USER,
                    "public_key": owner_key,
                    "display_name": "Proxy User"
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(owner_content["document_version"].as_u64().unwrap(), 3);

    let changed_owner_err = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-owner-change-3",
                "name": PROXY_USER,
                "doc_type": "owner",
                "document": {
                    "name": PROXY_USER,
                    "public_key": {"kty":"OKP","crv":"Ed25519","x":"evil-key"}
                }
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(changed_owner_err.contains("[SN:1000:invalid_params]"));
    assert!(changed_owner_err.contains("cannot be changed"));
    let projected_owner = registry.resolve_document(PROXY_USER, "owner").unwrap();
    assert_eq!(projected_owner.document_state.version, 3);

    // relay_assignment 仍不能借通用入口绕过 internal/admin 边界。
    let reserved_doc_err = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": PROXY_USER,
                "doc_type": "relay_assignment",
                "document": { "relays": ["relay1.buckyos.ai"] }
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(reserved_doc_err.contains("[SN:1000:invalid_params]"));
    assert!(reserved_doc_err.contains("internal-only"));

    // --- 跨用户 name 拒绝 ---
    let cross_user_err = bns_krpc
        .call(
            "bns.publish_dns_txt",
            json!({
                "name": "otheruser",
                "mode": "add",
                "value": "pkx=evil"
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(cross_user_err.contains("[SN:1018:cross_user_access_denied]"));

    let cross_user_document_err = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": "otheruser",
                "doc_type": "zone",
                "document": { "oods": ["evil"] }
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(cross_user_document_err.contains("[SN:1018:cross_user_access_denied]"));

    // --- 客户端不能指定 controller_address（未知字段直接拒绝）---
    let unknown_field_err = bns_krpc
        .call(
            "bns.publish_dns_txt",
            json!({
                "name": PROXY_USER,
                "mode": "add",
                "value": "pkx=x",
                "controller_address": PROXY_CONTROLLER_A
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(unknown_field_err.contains("[SN:1000:invalid_params]"));
    assert!(unknown_field_err.contains("controller_address"));

    let unknown_document_field_err = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": { "oods": ["ood1"] },
                "authority": {}
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(unknown_document_field_err.contains("[SN:1000:invalid_params]"));
    assert!(unknown_document_field_err.contains("authority"));

    // --- 无 token 拒绝 ---
    let no_token_err = kRPC::new(bns_proxy_url.as_str(), None)
        .call(
            "bns.publish_dns_txt",
            json!({ "name": PROXY_USER, "mode": "add", "value": "pkx=x" }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(no_token_err.contains("[SN:1006:auth_required]"));

    let no_token_document_err = kRPC::new(bns_proxy_url.as_str(), None)
        .call(
            "bns.publish_document",
            json!({
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": { "oods": ["ood1"] }
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(no_token_document_err.contains("[SN:1006:auth_required]"));

    // --- internal-only 方法不暴露在外部 HTTP 路径 ---
    for method in [
        "bns.publish_relay_assignment",
        "bns.register_name_bootstrap",
    ] {
        let err = bns_krpc
            .call(method, json!({ "name": PROXY_USER }))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.contains("not available on /kapi/sn/bns-proxy"),
            "{method} must be internal-only, got: {err}"
        );
    }

    // --- internal 路径（"/"）：relay assignment / bootstrap 恢复可用 ---
    let internal_krpc = kRPC::new(internal_url.as_str(), None);
    let result = internal_krpc
        .call(
            "bns.publish_relay_assignment",
            json!({
                "name": PROXY_USER,
                "relay_assignment": { "relays": ["relay1.buckyos.ai"] }
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["status"].as_str().unwrap(), "submitted");
    assert_eq!(result["doc_type"].as_str().unwrap(), "relay_assignment");

    const RECOVER_USER: &str = "bnsrecoveruser";
    let result = internal_krpc
        .call(
            "bns.register_name_bootstrap",
            json!({
                "request_id": "sn:register:bnsrecoveruser",
                "name": RECOVER_USER,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["status"].as_str().unwrap(), "submitted");
    assert_eq!(result["reused"].as_bool().unwrap(), false);
    let first_tx_hash = result["tx_hash"].as_str().unwrap().to_string();

    // Cross the old second-based created_at boundary before replaying.
    tokio::time::sleep(tokio::time::Duration::from_millis(1_100)).await;

    // 同 request_id 幂等重放：返回同一笔 TX，reused=true。
    let replay = internal_krpc
        .call(
            "bns.register_name_bootstrap",
            json!({
                "request_id": "sn:register:bnsrecoveruser",
                "name": RECOVER_USER,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
        .await
        .unwrap();
    assert_eq!(replay["tx_hash"].as_str().unwrap(), first_tx_hash);
    assert!(replay["reused"].as_bool().unwrap());

    // --- 登录路径回归：proxy 存在时 need_bind_owner_key = false ---
    let result = auth_krpc
        .call(
            "auth.login",
            json!({ "name": PROXY_USER, "pwd_hash": "12345678" }),
        )
        .await
        .unwrap();
    assert!(!result["need_bind_owner_key"].as_bool().unwrap());

    // --- 内部 Zone Resolver ingress：已在 BNS 发布 zone 文档的用户，Zone locker 拿到可用回答 ---
    let (_zone_signing_key, zone_pkcs8_bytes) = generate_ed25519_key();
    let zone_encoding_key = jsonwebtoken::EncodingKey::from_ed_der(zone_pkcs8_bytes.as_slice());
    let zone_iat = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let zone_boot: ZoneBootDocument = serde_json::from_value(json!({
        "oods": ["ood1"],
        "iat": zone_iat,
        "exp": zone_iat + 3600,
    }))
    .unwrap();
    let locker_zone_jwt = zone_boot
        .encode(Some(&zone_encoding_key))
        .unwrap()
        .to_string();
    let result = bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "request_id": "publish-zone-jwt-locker",
                "name": PROXY_USER,
                "doc_type": "zone",
                "document": locker_zone_jwt
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let internal_server: Arc<dyn HttpServer> = sn.clone();
    let internal_http_addr = spawn_test_http_server_with_dst(
        internal_server,
        Some(INTERNAL_ZONE_RESOLVER_ADDR.to_string()),
    )
    .await;
    let zone_locker = ZoneLocker::new(ZoneLockerConfig {
        endpoint: format!("http://{}", internal_http_addr),
        connect_timeout: Duration::from_millis(100),
        request_timeout: Duration::from_secs(1),
    });
    let zone_did = DID::from_str(format!("did:bns:{}", PROXY_USER).as_str()).unwrap();
    let locker_opts = ResolveOpts::new().normalize(Duration::from_secs(5));
    let answer = zone_locker
        .get_document(
            &zone_did,
            &DidDocType::Zone,
            &Revision::current(),
            &locker_opts,
        )
        .await;
    assert!(
        !answer.is_unknown(),
        "SN internal response must be a Zone answer: {}",
        answer.reason_text()
    );
    assert_eq!(
        answer.body,
        Some(EncodedDocument::Jwt(locker_zone_jwt.clone()))
    );
    let info = answer.publish_info.as_ref().unwrap();
    assert_eq!(info.type_state, Some(TypeState::Active));
    assert_eq!(
        info.latest_revision().map(|revision| revision.iat),
        Some(zone_iat)
    );
    assert!(info.checked_at.is_some());
    assert!(info.valid_until.is_some());
}

#[tokio::test]
async fn test_auth_register_does_not_create_user_before_chain_receipt() {
    init_logging("sn", false);
    const USERNAME: &str = "receiptwaituser";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, true).await;
    let http_server: Arc<dyn HttpServer> = sn.clone();
    let http_addr = spawn_test_http_server(http_server).await;
    let auth_krpc = kRPC::new(format!("http://{http_addr}/kapi/sn/auth").as_str(), None);

    let error = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": USERNAME,
                "email": "receipt-wait@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "asset_owner": PROXY_USER_OWNER
            }),
        )
        .await
        .unwrap_err()
        .to_string();

    assert!(error.contains("timed out waiting for BNS EVM tx receipt"));
    assert!(!sn.auth_db().is_user_exist(USERNAME).await.unwrap());
    assert!(sn
        .auth_db()
        .check_active_code(CLEAR_STATE_ACTIVE_CODE)
        .await
        .unwrap());
}

#[tokio::test]
async fn test_sn_bns_proxy_dns_txt_projection_visible_after_submit() {
    init_logging("sn", false);
    const PROXY_USER: &str = "bnsprojuser";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, registry) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), false, false)
            .await;

    let http_server: Arc<dyn HttpServer> = sn.clone();
    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let bns_proxy_url = format!("{}/kapi/sn/bns-proxy", base_url);

    // devtest 模式：asset_owner 缺省回落为绑定 controller 地址。
    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": PROXY_USER,
                "email": "proxy-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    let access_token = result["access_token"].as_str().unwrap().to_string();
    let bns = result["bns"].as_object().unwrap();
    let bound_controller = bns["controller_address"].as_str().unwrap().to_string();
    assert_eq!(bns["asset_owner"].as_str().unwrap(), bound_controller);

    let dns_name = format!("{}.web3.buckyos.ai", PROXY_USER);
    let bns_krpc = kRPC::new(bns_proxy_url.as_str(), Some(access_token));
    let result = bns_krpc
        .call(
            "bns.publish_dns_txt",
            json!({
                "name": PROXY_USER,
                "mode": "add",
                "value": "pkx=stale"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["status"].as_str().unwrap(), "submitted");

    let stale_dns =
        NameServer::query(sn.as_ref(), dns_name.as_str(), Some(RecordType::TXT), None)
            .await
            .unwrap();
    assert!(stale_dns.txt.iter().any(|txt| txt == "pkx=stale"));
    assert!(!stale_dns.txt.iter().any(|txt| txt == "pkx=projection"));
    let stale_cache_state = sn.bns_dns_cache_query_state(dns_name.as_str()).unwrap();

    let result = bns_krpc
        .call(
            "bns.publish_dns_txt",
            json!({
                "name": PROXY_USER,
                "mode": "add",
                "value": "pkx=projection"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["status"].as_str().unwrap(), "submitted");

    // 权威状态经「链→indexer 投影」可见（测试里状态机即投影源）。
    let handler: Arc<dyn BnsRpcApi> =
        Arc::new(bns_indexer::CentralizedBnsIndexerHandler::new(registry));
    let reader = BnsRpcClient::new_in_process(handler);
    let resolved = reader
        .resolve_document(PROXY_USER, "dns_txt")
        .await
        .unwrap();
    let inline = String::from_utf8(resolved.document_state.document.inline_document).unwrap();
    assert!(inline.contains("pkx=projection"), "{inline}");
    assert!(sn
        .name_info_cache
        .query(dns_name.as_str(), RecordType::TXT)
        .is_none());

    // Simulate a DNS query that started before invalidation and completed
    // afterward. Its old generation must not be allowed to repopulate the
    // cache with a long-lived stale value.
    let inserted = sn.update_bns_dns_cache_if_current(Some(&stale_cache_state), || {
        sn.name_info_cache.add(
            dns_name.as_str(),
            RecordType::TXT,
            stale_dns.clone(),
            Some(600),
        );
    });
    assert!(!inserted);
    let projected_dns = NameServer::query(
        sn.as_ref(),
        dns_name.to_ascii_uppercase().as_str(),
        Some(RecordType::TXT),
        None,
    )
    .await
    .unwrap();
    assert!(
        projected_dns.txt.iter().any(|txt| txt == "pkx=projection"),
        "{:?}",
        projected_dns.txt
    );

    // Expire the projection bypass without waiting a minute. The raced
    // old generation must still be rejected, and a mixed-case query must
    // continue to resolve and cache the projected value.
    {
        let mut states = sn
            .bns_dns_cache_state
            .write()
            .unwrap_or_else(|err| err.into_inner());
        states.get_mut(PROXY_USER).unwrap().bypass_until = Instant::now();
    }
    let inserted_after_bypass =
        sn.update_bns_dns_cache_if_current(Some(&stale_cache_state), || {
            sn.name_info_cache
                .add(dns_name.as_str(), RecordType::TXT, stale_dns, Some(600));
        });
    assert!(!inserted_after_bypass);

    let projected_after_bypass = NameServer::query(
        sn.as_ref(),
        dns_name.to_ascii_uppercase().as_str(),
        Some(RecordType::TXT),
        None,
    )
    .await
    .unwrap();
    assert!(
        projected_after_bypass
            .txt
            .iter()
            .any(|txt| txt == "pkx=projection"),
        "{:?}",
        projected_after_bypass.txt
    );
}

#[test]
fn test_validate_registration_username() {
    for username in ["validuser", "my-device"] {
        assert!(
            SNServer::validate_registration_username(username).is_ok(),
            "expected valid username: {}",
            username
        );
        assert!(
            canonical_bns_name(username).is_ok(),
            "SN-valid username must also be a valid BNS name: {}",
            username
        );
    }

    for (username, expected_reason) in [
        ("", "username is empty"),
        ("short", "username does not meet naming rules"),
        ("waterflier", "username does not meet naming rules"),
        ("security", "username does not meet naming rules"),
        ("UserName", "username does not meet naming rules"),
        ("1starter", "username does not meet naming rules"),
        ("user-", "username does not meet naming rules"),
        ("user_name", "username does not meet naming rules"),
        ("sub.domain", "username does not meet naming rules"),
        ("sub.admin.domain", "username does not meet naming rules"),
        ("double..dot", "username does not meet naming rules"),
    ] {
        let err = SNServer::validate_registration_username(username).unwrap_err();
        assert_eq!(err, expected_reason, "unexpected reason for {}", username);
    }

    let tempdir = tempfile::tempdir().unwrap();
    let reserved_file = tempdir.path().join(RESERVED_USER_NAMES_FILE);
    std::fs::write(&reserved_file, "# comment\npremiumname\n").unwrap();
    std::env::set_var(
        RESERVED_USER_NAMES_FILE_ENV,
        reserved_file.to_string_lossy().to_string(),
    );
    let err = SNServer::validate_registration_username("premiumname").unwrap_err();
    assert_eq!(err, "username is reserved by server");

    // 白名单：放开长度下限和内置黑名单，格式规则照旧，保留名优先。
    std::fs::write(&reserved_file, "premiumname\nvip\n").unwrap();
    let whitelist_file = tempdir.path().join(WHITELIST_USER_NAMES_FILE);
    std::fs::write(
        &whitelist_file,
        "# comment\nlzc\n  Joe  \nadmin\nvip\n1abc\nab-\nab_c\nsub.x\n",
    )
    .unwrap();
    std::env::set_var(
        WHITELIST_USER_NAMES_FILE_ENV,
        whitelist_file.to_string_lossy().to_string(),
    );
    for username in ["lzc", "joe", "admin", "validuser"] {
        assert!(
            SNServer::validate_registration_username(username).is_ok(),
            "expected whitelisted or normal username to pass: {}",
            username
        );
    }
    for (username, expected_reason) in [
        ("bob", "username does not meet naming rules"),
        ("short", "username does not meet naming rules"),
        ("1abc", "username does not meet naming rules"),
        ("ab-", "username does not meet naming rules"),
        ("ab_c", "username does not meet naming rules"),
        ("sub.x", "username does not meet naming rules"),
        ("vip", "username is reserved by server"),
    ] {
        let err = SNServer::validate_registration_username(username).unwrap_err();
        assert_eq!(err, expected_reason, "unexpected reason for {}", username);
    }
    std::env::remove_var(WHITELIST_USER_NAMES_FILE_ENV);
    assert!(SNServer::validate_registration_username("lzc").is_err());
    std::env::remove_var(RESERVED_USER_NAMES_FILE_ENV);
}

#[test]
fn test_zonegate_ip_filter_only_blocks_172_private_range() {
    assert!(is_filtered_zonegate_ip("172.17.0.1".parse().unwrap()));
    assert!(is_filtered_zonegate_ip("172.31.255.254".parse().unwrap()));

    assert!(!is_filtered_zonegate_ip("192.168.100.191".parse().unwrap()));
    assert!(!is_filtered_zonegate_ip("207.246.96.13".parse().unwrap()));
    assert!(!is_filtered_zonegate_ip(
        "240e:3b3:30c0:930::47f".parse().unwrap()
    ));
}

#[tokio::test]
#[ignore = "legacy V1/root compatibility API removed by SN API refactor"]
async fn test_sn_api() {
    init_logging("sn", false);
    let (user_signing_key, user_pkcs8_bytes) = generate_ed25519_key();
    let user_public_key = encode_ed25519_sk_to_pk_jwk(&user_signing_key);
    let user_encoding_key = jsonwebtoken::EncodingKey::from_ed_der(user_pkcs8_bytes.as_slice());

    let now = SystemTime::now();
    let zone_boot_config = json!({
        "oods": ["ood1"],
        "exp": now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() + 3600,
        "iat": now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs(),
    });
    let zone_boot_config: ZoneBootDocument = serde_json::from_value(zone_boot_config).unwrap();
    let zone_jwt = zone_boot_config
        .encode(Some(&user_encoding_key))
        .unwrap()
        .to_string();

    let (_user_token, mut user_session) = RPCSessionToken::generate_jwt_token(
        TEST_USER,
        "active_service",
        None,
        &user_encoding_key,
    )
    .unwrap();
    user_session.aud = Some("sn".to_string());
    let user_token = user_session
        .generate_jwt(None, &user_encoding_key)
        .unwrap()
        .to_string();
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(jwk).unwrap());
    let mini_config_jwt = DeviceMiniDocument::new_by_device_document(&device_config);
    let mini_config_jwt = mini_config_jwt
        .to_jwt(&user_encoding_key)
        .unwrap()
        .to_string();
    let device_info = DeviceInfo::from_device_doc(&device_config);

    let encoding_key = jsonwebtoken::EncodingKey::from_ed_der(pkcs8_bytes.as_slice());
    // device signed token: userid is device_name (e.g. "ood1")
    let (_token, mut session) =
        RPCSessionToken::generate_jwt_token("ood1", "cyfs_gateway", None, &encoding_key)
            .unwrap();
    session.aud = Some("sn".to_string());
    let token = session
        .generate_jwt(None, &encoding_key)
        .unwrap()
        .to_string();

    // token and user_token are used by different flows below:
    // - token: used for cyfs_gateway (should NOT be allowed to register device)
    // - user_token: used for active_service (should be allowed to register device)

    let (signing_key2, pkcs8_bytes2) = generate_ed25519_key();
    let jwk2 = encode_ed25519_sk_to_pk_jwk(&signing_key2);
    let device_config2 =
        DeviceDocument::new_by_jwk("ood2", serde_json::from_value(jwk2).unwrap());

    let encoding_key2 = jsonwebtoken::EncodingKey::from_ed_der(pkcs8_bytes2.as_slice());
    let (_token2, mut session2) =
        RPCSessionToken::generate_jwt_token(TEST_USER, "cyfs_gateway", None, &encoding_key2)
            .unwrap();
    session2.aud = Some("sn".to_string());
    let token2 = session2
        .generate_jwt(None, &encoding_key2)
        .unwrap()
        .to_string();

    let sn_factory = SnServerFactory::new();

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();

    {
        let db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        db.initialize_database().await.unwrap();
        db.insert_activation_code(CLEAR_STATE_ACTIVE_CODE)
            .await
            .unwrap();
    }
    let config = json!({
        "id": "test",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "db_path": db.path().to_str().unwrap(),
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    let servers = sn_factory.create(Arc::new(config), None).await.unwrap();
    let mut http_server = None;
    for server in servers.iter() {
        if let Server::Http(server) = server {
            http_server = Some(server.clone());
        }
    }
    let http_server = http_server.unwrap();

    let mut dns_server = None;
    for server in servers.iter() {
        if let Server::NameServer(server) = server {
            dns_server = Some(server.clone());
        }
    }
    let dns_server = dns_server.unwrap();

    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);

    let krpc = kRPC::new(base_url.as_str(), Some(token.clone()));
    let result = krpc
        .call(
            "check_username",
            json!({
                "username": TEST_USER
            }),
        )
        .await
        .unwrap();
    assert!(result
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_bool()
        .unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "ok");
    assert_eq!(result["normalized_name"].as_str().unwrap(), TEST_USER);

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": "short"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");
    assert_eq!(
        result["message"].as_str().unwrap(),
        "username does not meet naming rules"
    );

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": "user_name"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": "sub.domain"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let invalid_register_result = krpc
        .call(
            "register_user",
            json!({
                "user_name": "sub.domain",
                "public_key": user_public_key.to_string(),
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "zone_config": zone_jwt,
                "user_domain": "sub.domain.buckyos.ai",
            }),
        )
        .await;
    assert!(invalid_register_result.is_err());
    let invalid_register_err = invalid_register_result.err().unwrap().to_string();
    assert!(invalid_register_err.contains("username does not meet naming rules"));

    let result = krpc
        .call(
            "register_user",
            json!({
                "user_name": TEST_USER,
                "public_key": user_public_key.to_string(),
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "zone_config": zone_jwt,
                "user_domain": format!("{}.buckyos.ai", TEST_USER),
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        result
            .as_object()
            .unwrap()
            .get("code")
            .unwrap()
            .as_i64()
            .unwrap(),
        0
    );

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": TEST_USER
            }),
        )
        .await
        .unwrap();
    assert!(!result
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_bool()
        .unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "already_exists");
    assert!(result["message"]
        .as_str()
        .unwrap()
        .contains("already exists"));

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": "security"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let result = krpc
        .call(
            "register",
            json!({
                "user_name": TEST_USER,
                "device_name": "ood1",
                "device_did": device_config.id.clone(),
                "mini_config_jwt": mini_config_jwt.clone(),
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
            }),
        )
        .await;
    assert!(result.is_err());

    let krpc = kRPC::new(base_url.as_str(), Some(user_token.clone()));
    let result = krpc
        .call(
            "register",
            json!({
                "user_name": TEST_USER,
                "device_name": "ood1",
                "device_did": device_config.id.clone(),
                "mini_config_jwt": mini_config_jwt.clone(),
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
            }),
        )
        .await;
    assert!(result.is_ok());

    // --- DID resolve HTTP API ---
    let client = reqwest::Client::new();

    // did:bns:username type=boot
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:{}?type=boot",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert!(v.get("boot").is_some());

    // did:bns:username type=zone (default)
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:{}",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(v.get("user_name").unwrap().as_str().unwrap(), TEST_USER);
    assert!(v.get("boot").is_some());

    // did:web:domain -> routes to did:bns:username
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:web:{}.buckyos.ai",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(v.get("user_name").unwrap().as_str().unwrap(), TEST_USER);

    // did:bns:device.username type=doc
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:ood1.{}?type=doc",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert!(v.get("id").is_some());
    assert!(v.get("device_mini_config_jwt").is_some());

    // did:bns:device.domain -> routes domain -> username -> device
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:ood1.{}.buckyos.ai?type=doc",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert!(v.get("id").is_some());

    // did:bns:device.username type=info
    let resp = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:ood1.{}?type=info",
            base_url, TEST_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    //println!("v: {:?}", v);
    assert_eq!(v.get("device_name").unwrap().as_str().unwrap(), "ood1");
    assert_eq!(v.get("owner").unwrap().as_str().unwrap(), TEST_USER);
    //assert!(v.get("ip").is_some());

    // did:dev:public_key type=doc/info
    let did_dev = device_config.id.to_string();
    let resp = client
        .get(format!("{}/1.0/identifiers/{}?type=doc", base_url, did_dev))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert!(v.get("id").is_some());

    let resp = client
        .get(format!(
            "{}/1.0/identifiers/{}?type=info",
            base_url, did_dev
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(v.get("device_name").unwrap().as_str().unwrap(), "ood1");
    //assert!(v.get("ip").is_some());

    let krpc = kRPC::new(base_url.as_str(), Some(token.clone()));
    let result = krpc
        .call(
            "get",
            json!({
                "device_id": device_config.name,
                "owner_id": TEST_USER
            }),
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    let ret = serde_json::from_value::<DeviceInfo>(result);
    assert!(ret.is_ok());

    let result = krpc
        .call(
            "get_by_pk",
            json!({
                "public_key": user_public_key.to_string()
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = krpc
        .call(
            "add_dns_record",
            json!({
                "device_did": device_config2.id.to_string(),
                "domain": format!("{}.buckyos.ai", TEST_USER),
                "record_type": "A",
                "record": "127.0.0.1",
            }),
        )
        .await;
    assert!(result.is_err());

    let result = krpc
        .call(
            "add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("test.{}.web3.buckyos.ai", TEST_USER),
                "record_type": "A",
                "record": "127.0.0.1",
                "ttl": 600
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = krpc
        .call(
            "add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("{}.buckyos.ai", TEST_USER),
                "record_type": "A",
                "record": "127.0.0.1",
                "ttl": 600
            }),
        )
        .await;
    assert!(result.is_err());

    let result = krpc
        .call(
            "add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("_acme-challenge.{}.web3.buckyos.ai", TEST_USER),
                "record_type": "TXT",
                "record": "ERWSSDFERWERSD",
                "ttl": 600
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = dns_server
        .query(
            &format!("_acme-challenge.{}.web3.buckyos.ai", TEST_USER),
            Some(RecordType::TXT),
            None,
        )
        .await;
    assert!(result.is_ok());
    let name_info = result.unwrap();
    assert_eq!(name_info.txt.len(), 1);
    assert_eq!(name_info.txt[0], "ERWSSDFERWERSD");

    let result = dns_server
        .query(
            format!("test.{}.web3.buckyos.ai", TEST_USER).as_str(),
            Some(RecordType::A),
            None,
        )
        .await;
    assert!(result.is_ok());
    let name_info = result.unwrap();
    assert_eq!(name_info.address.len(), 1);
    assert_eq!(name_info.address[0].to_string(), "127.0.0.1");

    let result = krpc
        .call(
            "query_by_hostname",
            json!({
                "dest_host": format!("test.{}.web3.buckyos.ai", TEST_USER)
            }),
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert!(!ood_info.self_cert);

    let result = krpc
        .call(
            "remove_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("_acme-challenge.{}.web3.buckyos.ai", TEST_USER),
                "record_type": "TXT",
                "has_cert": true
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = dns_server
        .query(
            &format!("_acme-challenge.{}.web3.buckyos.ai", TEST_USER),
            Some(RecordType::TXT),
            None,
        )
        .await;
    assert!(result.is_ok());
    let name_info = result.unwrap();
    assert_eq!(name_info.txt.len(), 3);

    let krpc = kRPC::new(base_url.as_str(), Some(token2.clone()));
    let device_info2 = DeviceInfo::from_device_doc(&device_config2);
    let result = krpc
        .call(
            "update",
            json!({
                "device_info": device_info2,
                "owner_id": TEST_USER
            }),
        )
        .await;
    assert!(result.is_err());

    let krpc = kRPC::new(base_url.as_str(), Some(token.clone()));
    let mut device_info = DeviceInfo::from_device_doc(&device_config);
    device_info.cpu_info = Some("AMD".to_string());
    let result = krpc
        .call(
            "update",
            json!({
                "device_info": device_info,
                "owner_id": TEST_USER
            }),
        )
        .await;
    assert!(result.is_ok());

    let krpc = kRPC::new(base_url.as_str(), Some(token.clone()));
    let result = krpc
        .call(
            "get",
            json!({
                "device_id": device_config.name,
                "owner_id": TEST_USER
            }),
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    let ret = serde_json::from_value::<DeviceInfo>(result);
    assert!(ret.is_ok());
    let device_info = ret.unwrap();
    assert_eq!(device_info.cpu_info.unwrap(), "AMD");

    let result = krpc
        .call(
            "query_by_did",
            json!({
                "source_device_id": device_config.id.to_string(),
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = krpc
        .call(
            "query_by_hostname",
            json!({
                "dest_host": format!("test.{}.web3.buckyos.ai", TEST_USER)
            }),
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert!(ood_info.self_cert);

    // --- set_user_self_cert (device-signed) ---
    let result = krpc
        .call(
            "set_user_self_cert",
            json!({
                "name": TEST_USER,
                "self_cert": false
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = krpc
        .call(
            "query_by_hostname",
            json!({
                "dest_host": format!("test.{}.web3.buckyos.ai", TEST_USER)
            }),
        )
        .await;
    assert!(result.is_ok());
    let result = result.unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert!(!ood_info.self_cert);

    let result = krpc
        .call(
            "set_user_self_cert",
            json!({
                "name": TEST_USER,
                "self_cert": true
            }),
        )
        .await;
    assert!(result.is_ok());

    let result = krpc
        .call("clear_state_by_active_code", json!({}))
        .await
        .unwrap();
    assert_eq!(
        result
            .as_object()
            .unwrap()
            .get("code")
            .unwrap()
            .as_i64()
            .unwrap(),
        0
    );

    let result = krpc
        .call(
            "check_username",
            json!({
                "username": TEST_USER
            }),
        )
        .await
        .unwrap();
    assert!(result
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_bool()
        .unwrap());

    let result = krpc
        .call(
            "check_active_code",
            json!({
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    assert!(result
        .as_object()
        .unwrap()
        .get("valid")
        .unwrap()
        .as_bool()
        .unwrap());

    let result = krpc
        .call(
            "register_user",
            json!({
                "user_name": TEST_USER,
                "public_key": user_public_key.to_string(),
                "active_code": CLEAR_STATE_ACTIVE_CODE,
                "zone_config": zone_jwt,
                "user_domain": format!("{}.buckyos.ai", TEST_USER),
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        result
            .as_object()
            .unwrap()
            .get("code")
            .unwrap()
            .as_i64()
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn test_sn_refactored_api_paths() {
    init_logging("sn", false);
    const REFACTOR_USER: &str = "refactoruser";

    let (signing_key, _pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(jwk).unwrap());
    let device_info = DeviceInfo::from_device_doc(&device_config);

    const TAKEOVER_USER: &str = "takeoveruser";
    const TAKEOVER_ACTIVE_CODE: &str = "kO3pQ4rS5tU6vW7xY8zA";
    const EMAIL_CONFLICT_ACTIVE_CODE: &str = "email-conflict-active-code";

    let sn_factory = SnServerFactory::new();
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();

    {
        let db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        db.initialize_database().await.unwrap();
        db.insert_activation_code(CLEAR_STATE_ACTIVE_CODE)
            .await
            .unwrap();
        db.insert_activation_code(TAKEOVER_ACTIVE_CODE)
            .await
            .unwrap();
        db.insert_activation_code(EMAIL_CONFLICT_ACTIVE_CODE)
            .await
            .unwrap();
    }

    // domain.bind 的外部 DNS proof path 指向本地 mock DoH（RFC 8484）。
    let mock_doh = Arc::new(MockDohServer::new());
    let doh_addr = spawn_test_http_server(mock_doh.clone()).await;
    let bns_addr = spawn_test_http_server(Arc::new(ReadinessTestServer::new(
        ReadinessServerMode::Ready,
    )))
    .await;

    let config = json!({
        "id": "test-refactor",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "db_path": db.path().to_str().unwrap(),
        "auth_data_dir": auth_dir.path().to_str().unwrap(),
        "pkx_doh_url": format!("http://{}/dns-query", doh_addr),
        "bns_server_url": format!("http://{}", bns_addr),
        "bns_proxy": {
            "require_user_asset_owner": false,
            "controllers": [{
                "id": "default",
                "private_key": ANVIL_PRIVATE_KEY
            }]
        },
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    let servers = sn_factory.create(Arc::new(config), None).await.unwrap();
    let http_server = servers
        .iter()
        .find_map(|server| match server {
            Server::Http(server) => Some(server.clone()),
            _ => None,
        })
        .unwrap();

    let internal_http_addr = spawn_test_http_server_with_dst(
        http_server.clone(),
        Some(INTERNAL_ZONE_RESOLVER_ADDR.to_string()),
    )
    .await;
    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let internal_base_url = format!("http://{}", internal_http_addr);
    let root_url = format!("{}/kapi/sn", base_url);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let deviceinfo_url = format!("{}/kapi/sn/deviceinfo", base_url);

    let root_err = kRPC::new(root_url.as_str(), None)
        .call("auth.check_username", json!({ "name": REFACTOR_USER }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(root_err.contains("not available on /kapi/sn"));

    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let result = auth_krpc
        .call("auth.check_username", json!({ "name": REFACTOR_USER }))
        .await
        .unwrap();
    assert!(result["valid"].as_bool().unwrap());

    let missing_email_err = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": REFACTOR_USER,
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(missing_email_err.contains("[SN:1028:invalid_email]"));

    let invalid_email_err = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": REFACTOR_USER,
                "email": "not-an-email",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(invalid_email_err.contains("[SN:1028:invalid_email]"));

    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": REFACTOR_USER,
                "email": "refactor-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    let access_token = result["access_token"].as_str().unwrap().to_string();

    // The public and loopback Zone Resolver ingress share one SNServer but
    // select profiles only from transport metadata. Client-controlled
    // headers/query parameters cannot opt into the Internal profile.
    let client = reqwest::Client::new();
    let public_response = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:{}?profile=internal_zone_resolver",
            base_url, REFACTOR_USER
        ))
        .header("x-sn-resolver-profile", "internal_zone_resolver")
        .send()
        .await
        .unwrap();
    assert!(public_response.status().is_success());
    let public_body: Value = public_response.json().await.unwrap();
    assert!(public_body.get("didDocumentMetadata").is_none());

    let internal_response = client
        .get(format!(
            "{}/1.0/identifiers/did:bns:{}",
            internal_base_url, REFACTOR_USER
        ))
        .send()
        .await
        .unwrap();
    assert!(internal_response.status().is_success());
    assert_eq!(
        internal_response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .unwrap(),
        crate::sn_did_resolver::DID_RESOLUTION_CONTENT_TYPE
    );
    let internal_body: Value = internal_response.json().await.unwrap();
    assert_eq!(
        internal_body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "active"
    );
    assert_eq!(
        internal_body["didDocumentMetadata"]["buckyos"]["resolverRole"],
        "zone_resolver"
    );
    // 这个用户没有在 BNS 发布 zone 文档，内部端口回答的是 auth DB 投影（无 iat），
    // Zone locker 按 Unknown 处理。已发布 zone 文档时的 locker 回答见
    // test_sn_bns_proxy_rpc_paths 末尾。

    let forbidden_rpc = client
        .post(format!("{}/kapi/sn/auth", internal_base_url))
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_rpc.status(), StatusCode::NOT_FOUND);
    let forbidden_method = client
        .post(format!(
            "{}/1.0/identifiers/did:bns:{}",
            internal_base_url, REFACTOR_USER
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    let unknown_response = client
        .get(format!(
            "{}/1.0/identifiers/did:web:unmanaged.example?type=device",
            internal_base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_response.status(), StatusCode::NOT_FOUND);
    assert!(
        !unknown_response
            .text()
            .await
            .unwrap()
            .contains("documentStatus"),
        "an unmanaged DID must remain unknown rather than becoming a Zone negative"
    );

    let duplicate_email_err = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": "emaildupeuser",
                "email": "  REFACTOR-USER@EXAMPLE.COM  ",
                "pwd_hash": "different-password",
                "active_code": EMAIL_CONFLICT_ACTIVE_CODE
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(duplicate_email_err.contains("[SN:1029:email_already_bound]"));

    let auth_user_krpc = kRPC::new(auth_url.as_str(), Some(access_token.clone()));
    let removed_owner_key = auth_user_krpc
        .call("user.bind_owner_key", json!({ "public_key": {} }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(removed_owner_key.contains("not available on /kapi/sn/auth"));

    let device_krpc = kRPC::new(deviceinfo_url.as_str(), Some(access_token.clone()));
    let missing_device = "did:dev:missing-device";
    let missing_device_err = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_did",
            json!({
                "source_device_id": missing_device
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(missing_device_err.contains("registered device not found"));
    assert!(missing_device_err.contains(missing_device));
    assert!(missing_device_err.contains("registered device binding by zone and device_name"));

    let result = device_krpc
        .call(
            "device.register",
            json!({
                "device_name": "ood1",
                "device_did": device_config.id.to_string(),
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
                "ttl": 600
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), REFACTOR_USER);

    // Phase 2 authorization consumes only the already-verified semantic
    // DID's registration binding. The mock BNS has no device document, so
    // this succeeds only if resolve_ood_by_did does not inspect
    // verificationMethod or reconstruct a did:dev from resolver content.
    let scoped_ood = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_did",
            json!({
                "source_device_id": format!("did:bns:ood1.{}", REFACTOR_USER)
            }),
        )
        .await
        .unwrap();
    assert_eq!(scoped_ood["owner_id"], REFACTOR_USER);
    assert_eq!(
        scoped_ood["canonical_device_id"],
        device_config.id.to_string()
    );
    assert_eq!(
        scoped_ood["did_hostname"],
        DID::from_str(device_config.id.to_string().as_str())
            .unwrap()
            .to_host_name()
    );

    let result = device_krpc
        .call("device.get", json!({ "device_name": "ood1" }))
        .await
        .unwrap();
    assert_eq!(
        result["did"].as_str().unwrap(),
        device_config.id.to_string()
    );

    let result = device_krpc.call("device.list", json!({})).await.unwrap();
    assert_eq!(result["items"].as_array().unwrap().len(), 1);

    // `user.add_dns_record` keeps the SN-provided web3 bridge namespace in
    // AuthDB even before a traditional user_domain is bound. ACME can
    // therefore create and remove its short-lived TXT challenge without
    // publishing a BNS document on chain.
    let bridge_challenge = format!("_acme-challenge.{}.web3.buckyos.ai", REFACTOR_USER);
    let result = auth_user_krpc
        .call(
            "user.add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": bridge_challenge,
                "record_type": "TXT",
                "record": "temporary-acme-proof",
                "ttl": 60
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["device_name"].as_str().unwrap(), "ood1");

    let result = auth_user_krpc
        .call("user.list_dns_records", json!({}))
        .await
        .unwrap();
    let bridge_record = result["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"].as_str() == Some(bridge_challenge.as_str()))
        .unwrap();
    assert_eq!(bridge_record["record_type"], "TXT");
    assert_eq!(bridge_record["values"], json!(["temporary-acme-proof"]));

    let other_bridge_err = auth_user_krpc
        .call(
            "user.add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": "_acme-challenge.other.web3.buckyos.ai",
                "record_type": "TXT",
                "record": "not-owned"
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(other_bridge_err.contains("[SN:1015:invalid_domain]"));

    auth_user_krpc
        .call(
            "user.remove_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": bridge_challenge,
                "record_type": "TXT"
            }),
        )
        .await
        .unwrap();
    let result = auth_user_krpc
        .call("user.list_dns_records", json!({}))
        .await
        .unwrap();
    assert!(result["items"].as_array().unwrap().is_empty());

    let did_resp = reqwest::Client::new()
        .get(format!(
            "{}/1.0/identifiers/{}?type=info",
            base_url,
            device_config.id.to_string()
        ))
        .send()
        .await
        .unwrap();
    assert!(did_resp.status().is_success());
    let did_info: Value = did_resp.json().await.unwrap();
    assert_eq!(did_info["device_name"].as_str().unwrap(), "ood1");
    assert_eq!(
        did_info["did"].as_str().unwrap(),
        device_config.id.to_string()
    );

    let registered_did_hostname = device_config.id.to_host_name();
    let result = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_did",
            json!({
                "source_device_id": device_config.id.to_string()
            }),
        )
        .await
        .unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert_eq!(ood_info.did_hostname, registered_did_hostname);
    assert_eq!(ood_info.owner_id, REFACTOR_USER);
    assert_eq!(ood_info.state, SnOodState::Active);
    assert!(!ood_info.self_cert);

    let bns_device_did = format!("did:bns:ood1.{}", REFACTOR_USER);
    let result = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_did",
            json!({
                "source_device_id": bns_device_did
            }),
        )
        .await
        .unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert_eq!(ood_info.did_hostname, registered_did_hostname);
    assert_eq!(ood_info.owner_id, REFACTOR_USER);
    assert_eq!(ood_info.state, SnOodState::Active);
    assert!(!ood_info.self_cert);

    // 注册时没有可用 relay，AuthDB 已持久化 pending。node 注册后 provider
    // 内部补偿 assignment，resolver 随后只使用该 assignment 的双 IP。
    {
        let relay_db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        relay_db
            .register_relay_node(test_relay_registration(
                "relay-refactor",
                "relay-refactor.example",
            ))
            .await
            .unwrap();
        let assignment = relay_db
            .get_zone_relay(REFACTOR_USER)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(assignment.relay_id, "relay-refactor");
    }

    // 仅有在线上报不能生成静态 device_mini_doc；按 hostname 解析必须等待
    // BNS 静态文档发布，不能从 DeviceInfo 反向伪造身份文档。
    let nested_web3_host = format!("public.{}.web3.buckyos.ai", REFACTOR_USER);
    let nested_error = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_hostname",
            json!({
                "dest_host": nested_web3_host
            }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(nested_error.contains("[SN:1017:hostname_not_found]"));

    let result = auth_user_krpc
        .call(
            "user.set_self_cert",
            json!({
                "self_cert": true,
                "device_did": device_config.id.to_string()
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    let profile = auth_user_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert!(profile["self_cert"].as_bool().unwrap());

    let user_domain = format!("{}.buckyos.ai", REFACTOR_USER);
    let pkx_record = format!("_pkx.{}", user_domain);

    // §user_domain：外部 DNS 尚未配置 TXT 时，一站式 domain.bind 返回可
    // 重试错误；错误 payload 即「挑战」——携带待配置的 pkx_record_name
    // 与期望 pkx，不写入任何 binding。
    let bind_err = auth_user_krpc
        .call("domain.bind", json!({ "domain": user_domain }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(bind_err.contains("[SN:1016:domain_proof_failed]"));
    assert!(bind_err.contains(pkx_record.as_str()));
    let expected_pkx = extract_pkx_from_proof_error(bind_err.as_str());

    // 客户端传入 txt_records 不再是信任边界：伪造 proof 无法激活绑定，
    // 服务端只认自己的 DNS 查询。
    let forged_err = auth_user_krpc
        .call(
            "domain.bind",
            json!({
                "domain": user_domain,
                "txt_records": [expected_pkx]
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(forged_err.contains("[SN:1016:domain_proof_failed]"));
    let profile = auth_user_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert!(profile["user_domain"].is_null());

    // Beta2.2 不再保留两阶段验证 API 的兼容 alias。
    for removed_method in ["domain.begin_verify", "domain.verify"] {
        let removed_err = auth_user_krpc
            .call(removed_method, json!({ "domain": user_domain }))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(removed_err.contains("not available on /kapi/sn/auth"));
    }

    // 在「外部 DNS」（mock DoH）发布 PKX TXT 后，一站式 bind 成功激活。
    mock_doh.set_txt(pkx_record.as_str(), vec![format!("\"{}\"", expected_pkx)]);
    let bound = auth_user_krpc
        .call("domain.bind", json!({ "domain": user_domain }))
        .await
        .unwrap();
    assert_eq!(bound["code"].as_i64().unwrap(), 0);
    assert_eq!(bound["domain"].as_str().unwrap(), user_domain);
    assert_eq!(bound["pkx"].as_str().unwrap(), expected_pkx);
    assert_eq!(bound["pkx_record_name"].as_str().unwrap(), pkx_record);

    // user_domain 绑定不会改变静态设备文档来源；仍不得用在线态补文档。
    let user_domain_device_error = device_krpc
        .call(
            "deviceinfo.resolve_ood_by_hostname",
            json!({ "dest_host": format!("ood1.{}", user_domain) }),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(user_domain_device_error.contains("[SN:1017:hostname_not_found]"));

    let result = auth_user_krpc
        .call(
            "user.add_dns_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("home.{}", user_domain),
                "record_type": "A",
                "record": "127.0.0.1",
                "ttl": 600
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["device_name"].as_str().unwrap(), "ood1");

    let result = auth_user_krpc
        .call("user.list_dns_records", json!({}))
        .await
        .unwrap();
    assert_eq!(result["items"].as_array().unwrap().len(), 1);

    // §域名转让：新 DNS owner 完成自己的 PKX proof 即可接管同一 canonical
    // domain（历史绑定只作审计，不阻止），无需旧 owner 先 unbind。
    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": TAKEOVER_USER,
                "email": "takeover-user@example.com",
                "pwd_hash": "87654321",
                "active_code": TAKEOVER_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    let takeover_token = result["access_token"].as_str().unwrap().to_string();
    let takeover_krpc = kRPC::new(auth_url.as_str(), Some(takeover_token));

    let takeover_err = takeover_krpc
        .call("domain.bind", json!({ "domain": user_domain }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(takeover_err.contains("[SN:1016:domain_proof_failed]"));
    let takeover_pkx = extract_pkx_from_proof_error(takeover_err.as_str());
    assert_ne!(takeover_pkx, expected_pkx);

    // 新 owner 控制传统 DNS：替换 TXT 为自己的 PKX。
    mock_doh.set_txt(pkx_record.as_str(), vec![takeover_pkx.clone()]);
    let takeover_bound = takeover_krpc
        .call("domain.bind", json!({ "domain": user_domain }))
        .await
        .unwrap();
    assert_eq!(takeover_bound["code"].as_i64().unwrap(), 0);
    assert_eq!(takeover_bound["pkx"].as_str().unwrap(), takeover_pkx);

    // 旧 owner 的 user_domain 兼容缓存已被清理。
    let profile = auth_user_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert!(profile["user_domain"].is_null());
    let profile = takeover_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert_eq!(profile["user_domain"].as_str().unwrap(), user_domain);

    // §unbind：解绑后 SN-DNS 不再响应该 user_domain 及其子域名。
    takeover_krpc
        .call("domain.unbind", json!({ "domain": user_domain }))
        .await
        .unwrap();
    let profile = takeover_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert!(profile["user_domain"].is_null());
    assert!(device_krpc
        .call(
            "deviceinfo.resolve_ood_by_hostname",
            json!({ "dest_host": format!("ood1.{}", user_domain) }),
        )
        .await
        .is_err());
    mock_doh.remove_txt(pkx_record.as_str());

    let admin_on_auth = auth_user_krpc
        .call("admin.clear_state_by_active_code", json!({}))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(admin_on_auth.contains("not available on /kapi/sn/auth"));

    let admin_krpc = kRPC::new(base_url.as_str(), Some(access_token));
    let result = admin_krpc
        .call("admin.clear_state_by_active_code", json!({}))
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
}

/// 设备级凭证（device token）驱动 device.register / device.update 的
/// 端到端路径：node_daemon 侧按 `cyfs_gateway_api::generate_sn_device_token`
/// 签发，SN 侧 `sn_authority::require_sn_device` 校验并锚定 zone 登记的
/// 设备公钥。覆盖 SN-Auth.md 的 `Device(zone, device, did)` 上下文。
#[tokio::test]
async fn test_sn_device_token_report_paths() {
    init_logging("sn", false);
    const DEVTOKEN_USER: &str = "devtokenuser";

    let (device_signing_key, device_pkcs8_bytes) = generate_ed25519_key();
    let device_jwk = encode_ed25519_sk_to_pk_jwk(&device_signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(device_jwk).unwrap());
    let device_info = DeviceInfo::from_device_doc(&device_config);
    let device_encoding_key =
        jsonwebtoken::EncodingKey::from_ed_der(device_pkcs8_bytes.as_slice());
    let device_key_did = device_config.id.to_string();
    let device_scoped_did = format!("did:bns:ood1.{}", DEVTOKEN_USER);

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), false, false)
            .await;
    let http_server: Arc<dyn HttpServer> = sn;
    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let deviceinfo_url = format!("{}/kapi/sn/deviceinfo", base_url);
    let bns_proxy_url = format!("{}/kapi/sn/bns-proxy", base_url);

    let device_token = cyfs_gateway_api::generate_sn_device_token(
        device_key_did.as_str(),
        device_scoped_did.as_str(),
        None,
        &device_encoding_key,
    )
    .unwrap();
    let device_token_krpc = kRPC::new(deviceinfo_url.as_str(), Some(device_token.clone()));
    let update_params = json!({
        "device_name": "ood1",
        "device_ip": "127.0.0.1",
        "device_info": serde_json::to_string(&device_info).unwrap(),
        "ttl": 600
    });

    // zone 用户还不存在：设备 token 被拒（zone 归属无从谈起）。
    let err = device_token_krpc
        .call("device.update", update_params.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_permission_denied"), "{}", err);

    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": DEVTOKEN_USER,
                "email": "device-token-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    let access_token = result["access_token"].as_str().unwrap().to_string();

    // zone 权威侧尚无该设备的登记（无 BNS 文档、无历史登记）：拒绝，
    // 不允许"第一个来报的 key 自动成为锚"。
    let err = device_token_krpc
        .call("device.update", update_params.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_permission_denied"), "{}", err);
    assert!(err.contains("is not registered"), "{}", err);

    // 在线登记不能充当静态身份锚。先由账号在 BNS 发布 device_mini_doc，
    // 之后设备 token 才能通过公钥锚定。
    let bns_krpc = kRPC::new(bns_proxy_url.as_str(), Some(access_token.clone()));
    bns_krpc
        .call(
            "bns.publish_document",
            json!({
                "name": DEVTOKEN_USER,
                "doc_type": crate::sn_resolver::BNS_DOC_DEVICE_MINI,
                "document": {
                    "devices": {
                        "ood1": {
                            "did": device_key_did,
                            "mini_config_jwt": "test-device-mini-jwt"
                        }
                    }
                }
            }),
        )
        .await
        .unwrap();

    // 激活流程用账号 token完成设备首次在线登记。
    let account_krpc = kRPC::new(deviceinfo_url.as_str(), Some(access_token.clone()));
    let result = account_krpc
        .call(
            "device.register",
            json!({
                "device_name": "ood1",
                "device_did": device_key_did,
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
                "ttl": 600
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), DEVTOKEN_USER);

    // 设备 token 驱动周期上报（node_daemon 主循环路径）：device_did 缺省
    // 由凭证强制补齐。
    let result = device_token_krpc
        .call("device.update", update_params.clone())
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), DEVTOKEN_USER);
    assert_eq!(result["did"].as_str().unwrap(), device_key_did);

    // The same verified device identity may manage only exact ACME TXT
    // values in its own zone. The payload's device_did is deliberately
    // forged to prove authorization comes from the token context.
    let device_auth_krpc = kRPC::new(auth_url.as_str(), Some(device_token.clone()));
    let challenge = format!("_acme-challenge.{}.web3.buckyos.ai", DEVTOKEN_USER);
    for value in ["root-order", "wildcard-order", "root-order"] {
        device_auth_krpc
            .call(
                "user.add_dns_record",
                json!({
                    "device_did": "did:dev:forged-request-value",
                    "domain": challenge,
                    "record_type": "TXT",
                    "record": value,
                    "ttl": 600
                }),
            )
            .await
            .unwrap();
    }
    device_auth_krpc
        .call(
            "user.remove_dns_record",
            json!({
                "device_did": "did:dev:forged-request-value",
                "domain": challenge,
                "record_type": "TXT",
                "record": "root-order"
            }),
        )
        .await
        .unwrap();
    let account_auth_krpc = kRPC::new(auth_url.as_str(), Some(access_token.clone()));
    let records = account_auth_krpc
        .call("user.list_dns_records", json!({}))
        .await
        .unwrap();
    assert_eq!(records["items"].as_array().unwrap().len(), 1);
    assert_eq!(records["items"][0]["values"], json!(["wildcard-order"]));

    let err = device_auth_krpc
        .call(
            "user.add_dns_record",
            json!({
                "device_did": device_key_did,
                "domain": format!("www.{}.web3.buckyos.ai", DEVTOKEN_USER),
                "record_type": "A",
                "record": "127.0.0.1"
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_permission_denied"), "{}", err);

    let result = device_token_krpc
        .call(
            "deviceinfo.resolve_ood_by_did",
            json!({ "source_device_id": device_key_did }),
        )
        .await
        .unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert_eq!(ood_info.owner_id, DEVTOKEN_USER);
    assert_eq!(ood_info.state, SnOodState::Active);

    // ACME completion is reported by the registered device itself. The
    // payload DID is not trusted; zone ownership comes from the verified
    // device token and its registered key anchor.
    let result = device_auth_krpc
        .call(
            "user.set_self_cert",
            json!({
                "self_cert": true,
                "device_did": "did:dev:forged-request-value"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    let profile = account_auth_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert!(profile["self_cert"].as_bool().unwrap());

    // 越权：ood1 的设备 token 不能冒名上报 ood2。
    let err = device_token_krpc
        .call(
            "device.update",
            json!({
                "device_name": "ood2",
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_permission_denied"), "{}", err);
    assert!(err.contains("cannot report device ood2"), "{}", err);

    // 冒名：另一把 key 自签 sub，与 zone 登记的设备公钥锚定不上。
    let (rogue_signing_key, rogue_pkcs8_bytes) = generate_ed25519_key();
    let rogue_jwk = encode_ed25519_sk_to_pk_jwk(&rogue_signing_key);
    let rogue_x = rogue_jwk["x"].as_str().unwrap().to_string();
    let rogue_encoding_key =
        jsonwebtoken::EncodingKey::from_ed_der(rogue_pkcs8_bytes.as_slice());
    let rogue_token = cyfs_gateway_api::generate_sn_device_token(
        format!("did:dev:{}", rogue_x).as_str(),
        device_scoped_did.as_str(),
        None,
        &rogue_encoding_key,
    )
    .unwrap();
    let rogue_krpc = kRPC::new(deviceinfo_url.as_str(), Some(rogue_token));
    let err = rogue_krpc
        .call("device.update", update_params.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_permission_denied"), "{}", err);
    assert!(err.contains("does not match the registered key"), "{}", err);

    // 签名与 sub 不符（拿别人的 sub、用自己的 key 签）：验签直接失败。
    let forged_token = cyfs_gateway_api::generate_sn_device_token(
        device_key_did.as_str(),
        device_scoped_did.as_str(),
        None,
        &rogue_encoding_key,
    )
    .unwrap();
    let forged_krpc = kRPC::new(deviceinfo_url.as_str(), Some(forged_token));
    let err = forged_krpc
        .call("device.update", update_params.clone())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("invalid_token"), "{}", err);

    // 设备 token 只代表设备，不是账号：账号侧接口拒绝。
    let err = device_token_krpc
        .call("device.list", json!({}))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("invalid_token"), "{}", err);

    // 账号 token 的 device.update 路径不受影响（激活/管理面继续可用）。
    let result = account_krpc
        .call("device.update", update_params.clone())
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), DEVTOKEN_USER);

    // zone.get_info：账号 token 查询本 zone 运行态，zone 由服务端从
    // token 推导；尚未分配 relay 时 relay_sn 为 null。
    let result = account_auth_krpc
        .call("zone.get_info", json!({}))
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), DEVTOKEN_USER);
    assert_eq!(result["bns_name"].as_str().unwrap(), DEVTOKEN_USER);
    assert!(result["relay_sn"].is_null());
    assert!(result["self_cert"].as_bool().unwrap());

    // node 注册后 AuthDB provider 补偿 pending assignment；relay_sn 是
    // assignment join 的只读投影，设备 token 也能读到稳定 relay 名称。
    {
        let relay_db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        relay_db
            .register_relay_node(test_relay_registration(
                "relay-device-token",
                "us-sn.buckyos.ai",
            ))
            .await
            .unwrap();
        let assignment = relay_db
            .get_zone_relay(DEVTOKEN_USER)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(assignment.relay_id, "relay-device-token");
    }
    let result = device_auth_krpc
        .call("zone.get_info", json!({}))
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert_eq!(result["zone"].as_str().unwrap(), DEVTOKEN_USER);
    assert_eq!(result["relay_sn"].as_str().unwrap(), "us-sn.buckyos.ai");

    // 身份字段一律拒绝：不允许"看起来在查别的 zone"。
    let err = account_auth_krpc
        .call("zone.get_info", json!({ "zone": "otherzone" }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("invalid_params"), "{}", err);

    // 匿名不可查询。
    let err = kRPC::new(auth_url.as_str(), None)
        .call("zone.get_info", json!({}))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("auth_required"), "{}", err);

    // 路径强约束：zone.* 只在 /kapi/sn/auth。
    let err = device_token_krpc
        .call("zone.get_info", json!({}))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.contains("not available on /kapi/sn/deviceinfo"),
        "{}",
        err
    );

    // A fresh OOD install has a new device DID. The authenticated account
    // may replace its own same-name registration. An old device token
    // may still verify against a stale BNS projection, but cannot reclaim
    // the name through the strict device.update path.
    let (replacement_signing_key, _) = generate_ed25519_key();
    let replacement_jwk = encode_ed25519_sk_to_pk_jwk(&replacement_signing_key);
    let replacement_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(replacement_jwk).unwrap());
    let replacement_info = DeviceInfo::from_device_doc(&replacement_config);
    let replacement_did = replacement_config.id.to_string();
    let result = account_krpc
        .call(
            "device.register",
            json!({
                "device_name": "ood1",
                "device_did": replacement_did,
                "device_ip": "127.0.0.2",
                "device_info": serde_json::to_string(&replacement_info).unwrap(),
                "ttl": 600
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["did"].as_str().unwrap(), replacement_did);

    let devices = account_krpc.call("device.list", json!({})).await.unwrap();
    let items = devices["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["did"].as_str().unwrap(), replacement_did);

    let err = device_token_krpc
        .call("device.update", update_params)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("already bound"), "{}", err);
}

#[tokio::test]
#[ignore = "legacy BNS-in-SN route coverage replaced by refactored path test"]
async fn test_sn_account_api() {
    init_logging("sn", false);
    let (user_signing_key, user_pkcs8_bytes) = generate_ed25519_key();
    let user_public_key = encode_ed25519_sk_to_pk_jwk(&user_signing_key);
    let user_encoding_key = jsonwebtoken::EncodingKey::from_ed_der(user_pkcs8_bytes.as_slice());

    let now = SystemTime::now();
    let zone_boot_config = json!({
        "oods": ["ood1"],
        "exp": now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() + 3600,
        "iat": now.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs(),
    });
    let zone_boot_config: ZoneBootDocument = serde_json::from_value(zone_boot_config).unwrap();
    let zone_jwt = zone_boot_config
        .encode(Some(&user_encoding_key))
        .unwrap()
        .to_string();

    let (signing_key, _pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(jwk).unwrap());
    let mini_config_jwt = DeviceMiniDocument::new_by_device_document(&device_config)
        .to_jwt(&user_encoding_key)
        .unwrap()
        .to_string();
    let device_info = DeviceInfo::from_device_doc(&device_config);

    let sn_factory = SnServerFactory::new();

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();

    {
        let db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        db.initialize_database().await.unwrap();
        db.insert_activation_code(CLEAR_STATE_ACTIVE_CODE)
            .await
            .unwrap();
    }

    let config = json!({
        "id": "test",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "db_path": db.path().to_str().unwrap(),
        "auth_data_dir": auth_dir.path().to_str().unwrap(),
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    let servers = sn_factory.create(Arc::new(config), None).await.unwrap();
    let mut http_server = None;
    for server in servers.iter() {
        if let Server::Http(server) = server {
            http_server = Some(server.clone());
        }
    }
    let http_server = http_server.unwrap();

    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let sn_url = format!("{}/kapi/sn", base_url);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let bns_url = format!("{}/kapi/sn/bns", base_url);

    let root_krpc = kRPC::new(sn_url.as_str(), None);
    let result = root_krpc
        .call(
            "auth.check_username",
            json!({
                "name": TEST_ROOT_USER
            }),
        )
        .await
        .unwrap();
    assert!(result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "ok");
    assert_eq!(result["normalized_name"].as_str().unwrap(), TEST_ROOT_USER);

    let result = root_krpc
        .call(
            "auth.check_username",
            json!({
                "name": "short"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let result = root_krpc
        .call(
            "auth.check_username",
            json!({
                "name": "security"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let result = root_krpc
        .call(
            "check_username",
            json!({
                "username": TEST_LEGACY_USER
            }),
        )
        .await
        .unwrap();
    assert!(result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "ok");

    let result = root_krpc
        .call(
            "check_username",
            json!({
                "username": "1starter"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let result = auth_krpc
        .call(
            "auth.check_username",
            json!({
                "name": TEST_USER
            }),
        )
        .await
        .unwrap();
    assert!(result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "ok");

    let result = auth_krpc
        .call(
            "auth.check_username",
            json!({
                "name": "user_name"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let result = auth_krpc
        .call(
            "auth.check_username",
            json!({
                "name": "sub.domain"
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "invalid_username");

    let dotted_register_result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": "sub.domain",
                "email": "sub-domain@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await;
    assert!(dotted_register_result.is_err());
    let dotted_register_err = dotted_register_result.err().unwrap().to_string();
    assert!(dotted_register_err.contains("[SN:1001:invalid_username]"));

    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": TEST_USER,
                "email": "test-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    assert!(result["need_bind_owner_key"].as_bool().unwrap());
    let access_token = result["access_token"].as_str().unwrap().to_string();
    let refresh_token = result["refresh_token"].as_str().unwrap().to_string();

    let result = auth_krpc
        .call(
            "auth.check_username",
            json!({
                "name": TEST_USER
            }),
        )
        .await
        .unwrap();
    assert!(!result["valid"].as_bool().unwrap());
    assert_eq!(result["reason"].as_str().unwrap(), "already_exists");
    assert!(result["message"]
        .as_str()
        .unwrap()
        .contains("already exists"));

    let auth_me_krpc = kRPC::new(auth_url.as_str(), Some(access_token.clone()));
    let result = auth_me_krpc.call("auth.me", json!({})).await.unwrap();
    assert_eq!(result["name"].as_str().unwrap(), TEST_USER);
    assert!(!result["owner_key_bound"].as_bool().unwrap());

    let login_krpc = kRPC::new(auth_url.as_str(), None);
    let result = login_krpc
        .call(
            "auth.login",
            json!({
                "name": TEST_USER,
                "pwd_hash": "12345678"
            }),
        )
        .await
        .unwrap();
    let login_access_token = result["access_token"].as_str().unwrap().to_string();
    assert!(!login_access_token.is_empty());

    let login_with_legacy_active_code = login_krpc
        .call(
            "auth.login",
            json!({
                "name": TEST_USER,
                "pwd_hash": "12345678",
                "active_code": "wrong-active-code"
            }),
        )
        .await;
    assert!(login_with_legacy_active_code.is_ok());

    let invalid_login_result = login_krpc
        .call(
            "auth.login",
            json!({
                "name": TEST_USER,
                "pwd_hash": "wrong-password"
            }),
        )
        .await;
    assert!(invalid_login_result.is_err());
    let invalid_login_err = invalid_login_result.err().unwrap().to_string();
    assert!(invalid_login_err.contains("[SN:1005:invalid_password]"));

    let invalid_register_result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": "short",
                "email": "short@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await;
    assert!(invalid_register_result.is_err());
    let invalid_register_err = invalid_register_result.err().unwrap().to_string();
    assert!(invalid_register_err.contains("[SN:1001:invalid_username]"));

    let refresh_krpc = kRPC::new(auth_url.as_str(), None);
    let result = refresh_krpc
        .call(
            "auth.refresh",
            json!({
                "refresh_token": refresh_token.clone()
            }),
        )
        .await
        .unwrap();
    assert!(!result["access_token"].as_str().unwrap().is_empty());

    let logout_krpc = kRPC::new(auth_url.as_str(), Some(access_token.clone()));
    let result = logout_krpc
        .call(
            "auth.logout",
            json!({
                "refresh_token": refresh_token
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);
    let revoked_access_result = auth_me_krpc.call("auth.me", json!({})).await;
    assert!(revoked_access_result.is_err());
    assert!(revoked_access_result
        .err()
        .unwrap()
        .to_string()
        .contains("[SN:1007:invalid_token]"));

    let user_krpc = kRPC::new(bns_url.as_str(), Some(login_access_token.clone()));
    let result = user_krpc
        .call(
            "user.bind_owner_key",
            json!({
                "public_key": user_public_key.clone()
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let result = user_krpc
        .call("user.get_owner_key", json!({}))
        .await
        .unwrap();
    assert_eq!(
        result["public_key"]["x"].as_str().unwrap(),
        user_public_key["x"].as_str().unwrap()
    );

    let (_owner_token, mut owner_session) = RPCSessionToken::generate_jwt_token(
        TEST_USER,
        "active_service",
        None,
        &user_encoding_key,
    )
    .unwrap();
    owner_session.aud = Some("sn".to_string());
    let _owner_signed_token = owner_session
        .generate_jwt(None, &user_encoding_key)
        .unwrap()
        .to_string();

    let bns_user_krpc = kRPC::new(bns_url.as_str(), Some(login_access_token.clone()));
    let result = bns_user_krpc
        .call("user.get_profile", json!({}))
        .await
        .unwrap();
    assert_eq!(result["name"].as_str().unwrap(), TEST_USER);

    let user_domain = format!("{}.buckyos.ai", TEST_USER);
    let zone_krpc = kRPC::new(bns_url.as_str(), Some(login_access_token.clone()));
    let result = zone_krpc
        .call(
            "zone.bind_config",
            json!({
                "zone_config": zone_jwt,
                "user_domain": user_domain
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let result = zone_krpc.call("zone.get", json!({})).await.unwrap();
    assert_eq!(result["user_name"].as_str().unwrap(), TEST_USER);
    assert_eq!(result["user_domain"].as_str().unwrap(), user_domain);

    let device_krpc = kRPC::new(bns_url.as_str(), Some(login_access_token.clone()));
    let result = device_krpc
        .call(
            "device.register",
            json!({
                "device_name": "ood1",
                "device_did": device_config.id.clone(),
                "mini_config_jwt": mini_config_jwt.clone(),
                "device_ip": "127.0.0.1",
                "device_info": serde_json::to_string(&device_info).unwrap(),
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let result = device_krpc.call("device.list", json!({})).await.unwrap();
    assert_eq!(result["items"].as_array().unwrap().len(), 1);

    let dns_krpc = kRPC::new(sn_url.as_str(), Some(login_access_token.clone()));
    let result = dns_krpc
        .call(
            "dns.add_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("home.{}.buckyos.ai", TEST_USER),
                "record_type": "A",
                "record": "127.0.0.1",
                "ttl": 600,
                "has_cert": true
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let result = dns_krpc
        .call(
            "dns.remove_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": "home.other.buckyos.ai",
                "record_type": "A"
            }),
        )
        .await;
    assert!(result.is_err());
    let err = result.err().unwrap().to_string();
    assert!(err.contains("[SN:1015:invalid_domain]"));

    let did_krpc = kRPC::new(sn_url.as_str(), Some(login_access_token.clone()));
    let result = did_krpc
        .call(
            "did.set_document",
            json!({
                "obj_name": "profile",
                "did_document": {
                    "name": TEST_USER,
                    "version": 2
                },
                "doc_type": "profile"
            }),
        )
        .await
        .unwrap();
    assert!(!result["obj_id"].as_str().unwrap().is_empty());

    let result = did_krpc
        .call(
            "did.get_document",
            json!({
                "obj_name": "profile",
                "doc_type": "profile"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["did_document"]["name"].as_str().unwrap(), TEST_USER);

    let query_krpc = kRPC::new(sn_url.as_str(), Some(login_access_token.clone()));
    let result = query_krpc
        .call(
            "query.resolve_hostname",
            json!({
                "host": format!("home.{}.buckyos.ai", TEST_USER)
            }),
        )
        .await
        .unwrap();
    let ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert_eq!(ood_info.owner_id, TEST_USER.to_string());
    assert!(ood_info.self_cert);

    let result = root_krpc
        .call(
            "query.by_hostname",
            json!({
                "dest_host": format!("home.{}.buckyos.ai", TEST_USER)
            }),
        )
        .await
        .unwrap();
    let root_ood_info = serde_json::from_value::<OODInfo>(result).unwrap();
    assert_eq!(root_ood_info.owner_id, TEST_USER.to_string());
    assert!(root_ood_info.self_cert);

    let result = query_krpc
        .call(
            "query.resolve_did",
            json!({
                "did": format!("did:bns:{}", TEST_USER),
                "type": "zone"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["document"]["user_name"].as_str().unwrap(), TEST_USER);

    let result = query_krpc
        .call(
            "query.resolve_device",
            json!({
                "name": TEST_USER,
                "device_name": "ood1"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["device_name"].as_str().unwrap(), "ood1");

    let result = dns_krpc
        .call(
            "dns.remove_record",
            json!({
                "device_did": device_config.id.to_string(),
                "domain": format!("home.{}.buckyos.ai", TEST_USER),
                "record_type": "A"
            }),
        )
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let bns_admin_krpc = kRPC::new(bns_url.as_str(), Some(login_access_token));
    let result = bns_admin_krpc
        .call("admin.clear_state_by_active_code", json!({}))
        .await
        .unwrap();
    assert_eq!(result["code"].as_i64().unwrap(), 0);

    let result = auth_krpc
        .call(
            "auth.login",
            json!({
                "name": TEST_USER,
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await;
    assert!(result.is_err());
    let err = result.err().unwrap().to_string();
    assert!(err.contains("[SN:1004:user_auth_not_found]"));
}

// §3.2/§3.3/§3.4 阶段二安全回归：token claims、冻结用户旧 token 立即失效、
// 未经 PKX 校验的 user_domain 不能 bind、裸 access token 不能置 self_cert=true。
#[tokio::test]
#[ignore = "legacy /kapi/sn/bns zone binding coverage moved out of SN API"]
async fn test_sn_phase_two_security_regressions() {
    use crate::UserState;

    const REG_USER: &str = "regressuser";

    let sn_factory = SnServerFactory::new();
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    {
        let db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
            .await
            .unwrap();
        db.initialize_database().await.unwrap();
        db.insert_activation_code(CLEAR_STATE_ACTIVE_CODE)
            .await
            .unwrap();
    }
    let config = json!({
        "id": "test-sec",
        "host": "buckyos.ai",
        "ip": "127.0.0.1",
        "boot_jwt": "",
        "owner_pkx": "",
        "device_jwt": [],
        "db_path": db.path().to_str().unwrap(),
        "auth_data_dir": auth_dir.path().to_str().unwrap(),
    });
    let config: SNServerConfig = serde_json::from_value(config).unwrap();
    let servers = sn_factory.create(Arc::new(config), None).await.unwrap();
    let http_server = servers
        .iter()
        .find_map(|server| match server {
            Server::Http(server) => Some(server.clone()),
            _ => None,
        })
        .unwrap();
    // 独立打开同一 SQLite 文件，用于直接驱动用户状态（服务端读同一份文件）。
    let auth_db = SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
        .await
        .unwrap();

    let http_addr = spawn_test_http_server(http_server).await;
    let base_url = format!("http://{}", http_addr);
    let auth_url = format!("{}/kapi/sn/auth", base_url);
    let bns_url = format!("{}/kapi/sn/bns", base_url);

    // 注册 → 拿 access/refresh token。
    let auth_krpc = kRPC::new(auth_url.as_str(), None);
    let result = auth_krpc
        .call(
            "auth.register",
            json!({
                "name": REG_USER,
                "email": "registration-user@example.com",
                "pwd_hash": "12345678",
                "active_code": CLEAR_STATE_ACTIVE_CODE
            }),
        )
        .await
        .unwrap();
    let access_token = result["access_token"].as_str().unwrap().to_string();
    let refresh_token = result["refresh_token"].as_str().unwrap().to_string();

    // §3.2 token claims：access=sn/1h，refresh=sn-refresh/24h，sub=username，jti 存在。
    let access_session = RPCSessionToken::from_string(access_token.as_str()).unwrap();
    let refresh_session = RPCSessionToken::from_string(refresh_token.as_str()).unwrap();
    assert_eq!(access_session.sub.as_deref(), Some(REG_USER));
    assert_eq!(access_session.aud.as_deref(), Some("sn"));
    assert_eq!(refresh_session.aud.as_deref(), Some("sn-refresh"));
    assert!(access_session.jti.as_deref().is_some_and(|j| !j.is_empty()));
    assert!(refresh_session
        .jti
        .as_deref()
        .is_some_and(|j| !j.is_empty()));
    let access_exp = access_session.exp.unwrap();
    let refresh_exp = refresh_session.exp.unwrap();
    // 同批签发：refresh 比 access 多 23h（允许 ±2s 时钟抖动）。
    assert!(
        (82_798..=82_802).contains(&(refresh_exp - access_exp)),
        "refresh-access exp gap should be ~23h, got {}",
        refresh_exp - access_exp
    );

    // §3.4 裸 access token（无 device_did）不能开 self_cert。
    let bns_krpc = kRPC::new(bns_url.as_str(), Some(access_token.clone()));
    let self_cert_err = bns_krpc
        .call("user.set_self_cert", json!({ "self_cert": true }))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        self_cert_err.contains("[SN:1013:device_permission_denied]"),
        "unexpected self_cert error: {self_cert_err}"
    );
    // 未开启 self_cert：zone.get 仍为 false。
    let zone = bns_krpc.call("zone.get", json!({})).await.unwrap();
    assert!(!zone["self_cert"].as_bool().unwrap());

    // §3.3 未经 PKX 校验的 user_domain 不能 bind（绕过风险已堵）。
    let bind_err = bns_krpc
        .call(
            "zone.bind_config",
            json!({
                "zone_config": "{\"oods\":[\"ood1\"]}",
                "user_domain": format!("{}.buckyos.ai", REG_USER)
            }),
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        bind_err.contains("[SN:1015:invalid_domain]"),
        "unexpected bind error: {bind_err}"
    );

    // §3.2 冻结用户 → 旧 access token 立即失效（会话被撤销）。
    auth_db
        .set_user_state(REG_USER, UserState::Suspended)
        .await
        .unwrap();
    let me_err = kRPC::new(auth_url.as_str(), Some(access_token.clone()))
        .call("auth.me", json!({}))
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        me_err.contains("[SN:1007:invalid_token]"),
        "frozen user token should be rejected, got: {me_err}"
    );
}

fn cached_ood_info() -> OODInfo {
    OODInfo {
        did_hostname: "ood1.cacheduser.bns.did".to_string(),
        canonical_device_id: None,
        owner_id: "cacheduser".to_string(),
        self_cert: true,
        state: SnOodState::Active,
    }
}

async fn sn_with_hostname_ood_cache(
    db: &tempfile::NamedTempFile,
    auth_dir: &tempfile::TempDir,
    fresh_for: Duration,
) -> SNServer {
    let (sn, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false).await;
    (*sn).clone().with_hostname_ood_cache(RevalidatingCache::new(
        fresh_for,
        HOSTNAME_OOD_USABLE_FOR,
        16,
    ))
}

#[tokio::test]
async fn hostname_ood_answer_is_served_from_the_cache_while_fresh() {
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let sn = sn_with_hostname_ood_cache(&db, &auth_dir, HOSTNAME_OOD_FRESH_FOR).await;
    let cache = sn.hostname_ood_cache.clone().unwrap();

    // Nothing is registered, so an answer can only come from the cache.
    assert!(sn
        .query_device_by_hostname("cacheduser.web3.buckyos.ai")
        .await
        .is_none());
    cache.store("cacheduser.web3.buckyos.ai", cached_ood_info());

    let answer = sn
        .query_device_by_hostname("CachedUser.Web3.BuckyOS.ai.")
        .await
        .unwrap();
    assert_eq!(answer.did_hostname, cached_ood_info().did_hostname);
    assert!(answer.self_cert);
    // A hostname that does not resolve left no entry behind.
    assert!(cache.get("nobody.web3.buckyos.ai").is_none());
    assert!(sn
        .query_device_by_hostname("nobody.web3.buckyos.ai")
        .await
        .is_none());
    assert!(cache.get("nobody.web3.buckyos.ai").is_none());
}

#[tokio::test]
async fn stale_hostname_ood_answer_is_rechecked_against_the_resolver() {
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let sn = sn_with_hostname_ood_cache(&db, &auth_dir, Duration::ZERO).await;
    let cache = sn.hostname_ood_cache.clone().unwrap();
    cache.store("cacheduser.web3.buckyos.ai", cached_ood_info());

    // The stale answer still serves this lookup...
    assert!(sn
        .query_device_by_hostname("cacheduser.web3.buckyos.ai")
        .await
        .is_some());
    // ...while the resolver, which knows no such user, takes it back.
    tokio::time::timeout(Duration::from_secs(5), async {
        while cache.get("cacheduser.web3.buckyos.ai").is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stale answer was never rechecked");
    assert!(sn
        .query_device_by_hostname("cacheduser.web3.buckyos.ai")
        .await
        .is_none());
}

#[tokio::test]
async fn hostname_ood_cache_is_off_unless_enabled() {
    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (sn, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), true, false).await;
    assert!(sn.hostname_ood_cache.is_none());
}

/// 注册一个用户，把 ood1 的公钥发布到 BNS，返回该设备的 SN 设备 token。
async fn register_zone_device_token(base_url: &str, username: &str, active_code: &str) -> String {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device = DeviceDocument::new_by_jwk("ood1", serde_json::from_value(jwk).unwrap());
    let device_did = device.id.to_string();

    let result = kRPC::new(format!("{base_url}/kapi/sn/auth").as_str(), None)
        .call(
            "auth.register",
            json!({
                "name": username,
                "email": format!("{username}@example.com"),
                "pwd_hash": "12345678",
                "active_code": active_code
            }),
        )
        .await
        .unwrap();
    let access_token = result["access_token"].as_str().unwrap().to_string();
    kRPC::new(
        format!("{base_url}/kapi/sn/bns-proxy").as_str(),
        Some(access_token),
    )
    .call(
        "bns.publish_document",
        json!({
            "name": username,
            "doc_type": crate::sn_resolver::BNS_DOC_DEVICE_MINI,
            "document": {
                "devices": {
                    "ood1": { "did": device_did, "mini_config_jwt": "test-device-mini-jwt" }
                }
            }
        }),
    )
    .await
    .unwrap();
    cyfs_gateway_api::generate_sn_device_token(
        device_did.as_str(),
        format!("did:bns:ood1.{username}").as_str(),
        None,
        &jsonwebtoken::EncodingKey::from_ed_der(pkcs8_bytes.as_slice()),
    )
    .unwrap()
}

async fn provider_profile(
    base_url: &str,
    token: Option<&str>,
    did: &str,
) -> std::result::Result<Value, String> {
    kRPC::new(
        format!("{base_url}/kapi/aicc").as_str(),
        token.map(ToString::to_string),
    )
    .call("provider.profile", json!({ "did": did }))
    .await
    .map_err(|error| error.to_string())
}

#[tokio::test]
async fn provider_profile_serves_the_configured_assignment_to_the_zone_device() {
    init_logging("sn", false);
    const ALICE: &str = "aiccalice";
    const ALICE_DID: &str = "did:bns:aiccalice";
    const MALLORY: &str = "aiccmallory";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (unconfigured, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), false, false).await;
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("sn_aicc.json");
    let configured = Arc::new(SNServer {
        aicc_config: Arc::new(AiccConfigFile::new(Some(config_path.clone()))),
        ..(*unconfigured).clone()
    });
    let unconfigured_url = format!("http://{}", spawn_test_http_server(unconfigured).await);
    let base_url = format!("http://{}", spawn_test_http_server(configured).await);

    let alice = register_zone_device_token(&base_url, ALICE, CLEAR_STATE_ACTIVE_CODE).await;
    let mallory = register_zone_device_token(&base_url, MALLORY, "bnsProxyCode2").await;

    // 没有配置 AICC：明确回答 ineligible，但仍然先验签。
    let profile = provider_profile(&unconfigured_url, Some(&alice), ALICE_DID)
        .await
        .unwrap();
    assert_eq!(profile["state"], "ineligible");
    assert!(profile["message"].is_string());
    assert!(profile.get("base_url").is_none());
    let error = provider_profile(&unconfigured_url, None, ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("auth_required"), "{error}");

    // 配置了路径但还没有有效内容：可重试的错误。
    let error = provider_profile(&base_url, Some(&alice), ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("aicc_profile_unavailable"), "{error}");

    let write = |users: Value| {
        std::fs::write(
            &config_path,
            json!({
                "recharge_url": "https://sn.example.org/billing/ai-token",
                "servers": {
                    "bob": "https://bob.example/kapi/aicc",
                    "charlie": "https://charlie.example/kapi/aicc"
                },
                "default": "bob",
                "users": users
            })
            .to_string(),
        )
        .unwrap()
    };
    write(json!({}));
    assert_eq!(
        provider_profile(&base_url, Some(&alice), ALICE_DID)
            .await
            .unwrap(),
        json!({
            "state": "ready",
            "base_url": "https://bob.example/kapi/aicc",
            "recharge_url": "https://sn.example.org/billing/ai-token"
        })
    );

    // 改文件就是换服务器，SN 不重启。
    write(json!({ ALICE: { "server": "charlie" } }));
    let profile = provider_profile(&base_url, Some(&alice), ALICE_DID)
        .await
        .unwrap();
    assert_eq!(profile["base_url"], "https://charlie.example/kapi/aicc");
    for state in ["pending", "switching", "blocked", "ineligible"] {
        write(json!({ ALICE: { "state": state } }));
        let profile = provider_profile(&base_url, Some(&alice), ALICE_DID)
            .await
            .unwrap();
        assert_eq!(profile["state"], state);
        assert!(profile["message"].is_string(), "{state}");
        assert!(profile.get("base_url").is_none(), "{state}");
    }
    write(json!({}));

    // 没有 token、账号 token、别人的设备、伪造的设备都不行。
    let error = provider_profile(&base_url, None, ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("auth_required"), "{error}");
    let account = kRPC::new(format!("{base_url}/kapi/sn/auth").as_str(), None)
        .call("auth.login", json!({ "name": ALICE, "pwd_hash": "12345678" }))
        .await
        .unwrap();
    let error = provider_profile(&base_url, account["access_token"].as_str(), ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("invalid_token"), "{error}");
    let error = provider_profile(&base_url, Some(&mallory), ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("cross_user_access_denied"), "{error}");
    let (rogue_key, rogue_pkcs8) = generate_ed25519_key();
    let rogue_x = encode_ed25519_sk_to_pk_jwk(&rogue_key)["x"]
        .as_str()
        .unwrap()
        .to_string();
    let rogue = cyfs_gateway_api::generate_sn_device_token(
        format!("did:dev:{rogue_x}").as_str(),
        format!("did:bns:ood1.{ALICE}").as_str(),
        None,
        &jsonwebtoken::EncodingKey::from_ed_der(rogue_pkcs8.as_slice()),
    )
    .unwrap();
    let error = provider_profile(&base_url, Some(&rogue), ALICE_DID)
        .await
        .unwrap_err();
    assert!(error.contains("device_permission_denied"), "{error}");

    // `/kapi/aicc` 只有这一个方法，这个方法也只在 `/kapi/aicc`。
    let error = kRPC::new(format!("{base_url}/kapi/aicc").as_str(), Some(alice.clone()))
        .call("models.list", json!({}))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("Unknown method"), "{error}");
    let error = kRPC::new(format!("{base_url}/kapi/sn/auth").as_str(), Some(alice))
        .call("provider.profile", json!({ "did": ALICE_DID }))
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("Unknown method"), "{error}");
}

/// 远端 AuthDB：除 `get_user_aicc` 外都转给本地 SQLite 实现。
struct AiccAuthDbTestServer {
    inner: crate::SnAuthDbRpcHandler<SqliteSnAuthDB>,
    /// None 模拟还没有这个方法的旧 provider。
    aicc: std::sync::Mutex<Option<Value>>,
    queries: AtomicU64,
}

#[async_trait]
impl RPCHandler for AiccAuthDbTestServer {
    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
    ) -> std::result::Result<RPCResponse, RPCErrors> {
        if req.method != crate::METHOD_GET_USER_AICC {
            return self.inner.handle_rpc_call(req, ip_from).await;
        }
        assert_eq!(req.params["username"], "aiccremote");
        self.queries.fetch_add(1, Ordering::SeqCst);
        match self.aicc.lock().unwrap().clone() {
            Some(result) => Ok(RPCResponse::create_by_req(RPCResult::Success(result), &req)),
            None => Err(RPCErrors::UnknownMethod(req.method)),
        }
    }
}

#[async_trait]
impl HttpServer for AiccAuthDbTestServer {
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        cyfs_gateway_lib::serve_http_by_rpc_handler(req, info, self).await
    }

    fn id(&self) -> String {
        "aicc-auth-db-test".to_string()
    }

    fn http_version(&self) -> http::Version {
        http::Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

#[tokio::test]
async fn provider_profile_reads_the_assignment_from_a_remote_auth_db() {
    init_logging("sn", false);
    const DID: &str = "did:bns:aiccremote";

    let db = tempfile::NamedTempFile::with_suffix(".db").unwrap();
    let auth_dir = tempfile::tempdir().unwrap();
    let (local, _) =
        build_sn_with_bns_proxy(db.path().to_str().unwrap(), auth_dir.path(), false, false).await;
    let temp = tempfile::tempdir().unwrap();
    let config_path = temp.path().join("sn_aicc.json");
    std::fs::write(
        &config_path,
        json!({ "manage_url": "https://sn.example.org/userinfo" }).to_string(),
    )
    .unwrap();
    let aicc_config = Arc::new(AiccConfigFile::new(Some(config_path.clone())));

    let auth_db = Arc::new(AiccAuthDbTestServer {
        inner: crate::SnAuthDbRpcHandler::new(
            SqliteSnAuthDB::new_by_path(db.path().to_str().unwrap())
                .await
                .unwrap(),
        ),
        aicc: std::sync::Mutex::new(None),
        queries: AtomicU64::new(0),
    });
    let auth_db_addr = spawn_test_http_server(auth_db.clone()).await;
    let remote = Arc::new(SNServer {
        auth_db: Arc::new(crate::RemoteSnAuthDB::new_krpc_url(
            format!("http://{auth_db_addr}").as_str(),
            None,
        )),
        aicc_config: aicc_config.clone(),
        ..(*local).clone()
    });
    let local = Arc::new(SNServer {
        aicc_config,
        ..(*local).clone()
    });
    let local_url = format!("http://{}", spawn_test_http_server(local).await);
    let base_url = format!("http://{}", spawn_test_http_server(remote).await);
    let token = register_zone_device_token(&local_url, "aiccremote", CLEAR_STATE_ACTIVE_CODE).await;

    // 本地 AuthDB 没有分配数据。
    let profile = provider_profile(&local_url, Some(&token), DID)
        .await
        .unwrap();
    assert_eq!(profile["state"], "ineligible");
    assert_eq!(profile["manage_url"], "https://sn.example.org/userinfo");

    // provider 还没有这个方法：可重试的错误，不能说成 ineligible。
    let error = provider_profile(&base_url, Some(&token), DID)
        .await
        .unwrap_err();
    assert!(error.contains("aicc_profile_unavailable"), "{error}");

    // 鉴权失败或 did 不符时不查询分配，也就不会触发激活。
    let queries = auth_db.queries.load(Ordering::SeqCst);
    provider_profile(&base_url, None, DID).await.unwrap_err();
    provider_profile(&base_url, Some(&token), "did:bns:someoneelse")
        .await
        .unwrap_err();
    assert_eq!(auth_db.queries.load(Ordering::SeqCst), queries);

    let answer = |result: Value| {
        *auth_db.aicc.lock().unwrap() =
            Some(json!({ "ok": true, "result": result, "error": null }));
    };
    // provider 可以多带字段；状态变化不经过读缓存。
    answer(json!({ "zone": "aiccremote", "state": "pending" }));
    let profile = provider_profile(&base_url, Some(&token), DID)
        .await
        .unwrap();
    assert_eq!(profile["state"], "pending");
    answer(json!({
        "zone": "aiccremote",
        "state": "ready",
        "server_id": "jp-aicc-01",
        "zone_did": "did:web:aicc-jp01.example",
        "base_url": "https://aicc-jp01.example/kapi/aicc"
    }));
    assert_eq!(
        provider_profile(&base_url, Some(&token), DID)
            .await
            .unwrap(),
        json!({
            "state": "ready",
            "base_url": "https://aicc-jp01.example/kapi/aicc",
            "manage_url": "https://sn.example.org/userinfo"
        })
    );
    answer(Value::Null);
    let profile = provider_profile(&base_url, Some(&token), DID)
        .await
        .unwrap();
    assert_eq!(profile["state"], "ineligible");

    // 账号停用、激活凭据冲突重试没有用，回答 blocked；其他错误可以重试。
    let fail = |code: &str| {
        *auth_db.aicc.lock().unwrap() = Some(json!({
            "ok": false, "result": null, "error": { "code": code, "message": "internal detail" }
        }));
    };
    for code in ["blocked", "conflict"] {
        fail(code);
        let profile = provider_profile(&base_url, Some(&token), DID)
            .await
            .unwrap();
        assert_eq!(profile["state"], "blocked", "{code}");
        assert_eq!(profile["manage_url"], "https://sn.example.org/userinfo");
        assert!(profile.get("base_url").is_none(), "{code}");
        assert!(!profile.to_string().contains("internal detail"), "{code}");
    }
    for code in ["not_found", "d_b_error"] {
        fail(code);
        let error = provider_profile(&base_url, Some(&token), DID)
            .await
            .unwrap_err();
        assert!(error.contains("aicc_profile_unavailable"), "{error}");
        assert!(!error.contains("internal detail"), "{error}");
    }

    // 不合规的地址不外发。
    for base_url_value in [json!("http://aicc.example/kapi/aicc"), Value::Null] {
        answer(json!({ "state": "ready", "base_url": base_url_value }));
        let error = provider_profile(&base_url, Some(&token), DID)
            .await
            .unwrap_err();
        assert!(error.contains("aicc_profile_unavailable"), "{error}");
    }

    // 文件写了 servers 后不再查询 AuthDB。
    let queries = auth_db.queries.load(Ordering::SeqCst);
    std::fs::write(
        &config_path,
        json!({ "servers": { "bob": "https://bob.example/kapi/aicc" }, "default": "bob" })
            .to_string(),
    )
    .unwrap();
    let profile = provider_profile(&base_url, Some(&token), DID)
        .await
        .unwrap();
    assert_eq!(profile["base_url"], "https://bob.example/kapi/aicc");
    assert_eq!(auth_db.queries.load(Ordering::SeqCst), queries);
}
