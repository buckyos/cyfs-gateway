use super::{
    RtcpConnectionHandler, RtcpIdentityManagerConfig, connect_timeout_from_secs,
    load_rtcp_identity_material, sanitize_keep_tunnels, stream_idle_timeout_from_secs,
    validate_keep_tunnels,
};
use crate::global_process_chains::GlobalProcessChains;
use crate::{
    ConnectionManager, DatagramInfo, DefaultLimiterManager, GlobalCollectionManager,
    LimiterManagerRef, ProcessChainConfigs, RtcpInboundAdmissionConfig, RtcpLimitsConfig,
    RtcpLivenessConfig, RtcpPeerIdentityConfig, RtcpStack, RtcpStackConfig, RtcpStackContext,
    RtcpStackFactory, Server, ServerManager, ServerManagerRef, ServerResult, Stack,
    StackContext, StackFactory, StackManager, StackProtocol, StatManager, StatManagerRef,
    StreamInfo, StreamServer, TunnelEndpoint, TunnelManager, create_io_dump_stack_config,
    decode_io_dump_frames,
};
use buckyos_kit::AsyncStream;
use jsonwebtoken::EncodingKey;
use name_client::{
    DidDocType, IdentityMaterial, IdentityRoots, IdentityUsage, NameInfo, add_nameinfo_cache,
    commit_candidate_doc, init_name_lib_for_test, SourceRef,
};
use name_lib::{
    DID, DIDDocumentTrait, DeviceDocument, EncodedDocument, encode_ed25519_sk_to_pk_jwk,
    generate_ed25519_key, generate_ed25519_key_pair,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn anonymous_allowed_security() -> crate::RtcpSecurityConfig {
    let mut security = crate::RtcpSecurityConfig::default();
    security.inbound_admission.anonymous = crate::RtcpAnonymousAdmission::Allow;
    security
}

#[test]
fn rtcp_security_config_defaults_fail_closed_and_rejects_removed_keys() {
    let config: RtcpStackConfig = serde_yaml_ng::from_str(
        r#"
id: secure-defaults
protocol: rtcp
bind: 127.0.0.1:2981
hook_point: []
"#,
    )
    .unwrap();
    assert_eq!(
        config.peer_identity.requirement,
        crate::RtcpPeerIdentityRequirement::AuthorityCurrent
    );
    assert!(!config.peer_identity.dns_txt_bootstrap);
    assert_eq!(
        config.inbound_admission.anonymous,
        crate::RtcpAnonymousAdmission::Reject
    );
    assert_eq!(
        config.inbound_admission.named_min_relation,
        crate::RtcpNamedMinRelation::SameZone
    );

    let removed = match serde_yaml_ng::from_str::<RtcpStackConfig>(
        r#"
id: removed-fallback
protocol: rtcp
bind: 127.0.0.1:2981
hook_point: []
inbound_self_declared_fallback: true
"#,
    ) {
        Ok(_) => panic!("removed self-declared fallback key must be rejected"),
        Err(err) => err,
    };
    assert!(removed.to_string().contains("unknown field"));

    let known_owner: RtcpStackConfig = serde_yaml_ng::from_str(
        r#"
id: known-owner
protocol: rtcp
bind: 127.0.0.1:2981
hook_point: []
inbound_admission:
  named_min_relation: known_owner
"#,
    )
    .unwrap();
    assert_eq!(
        known_owner.inbound_admission.named_min_relation,
        crate::RtcpNamedMinRelation::KnownOwner
    );

    let unsupported = match serde_yaml_ng::from_str::<RtcpStackConfig>(
        r#"
id: unsupported-relation
protocol: rtcp
bind: 127.0.0.1:2981
hook_point: []
inbound_admission:
  named_min_relation: same_owner
"#,
    ) {
        Ok(_) => panic!("unimplemented named relation must be rejected"),
        Err(err) => err,
    };
    assert!(unsupported.to_string().contains("unknown variant"));
}

#[test]
fn rtcp_liveness_requires_consecutive_missed_pongs() {
    let mut missed = 0;
    assert!(!RtcpStack::record_liveness_probe(&mut missed, false, 3));
    assert!(!RtcpStack::record_liveness_probe(&mut missed, false, 3));
    assert_eq!(missed, 2);
    assert!(!RtcpStack::record_liveness_probe(&mut missed, true, 3));
    assert_eq!(missed, 0);
    assert!(!RtcpStack::record_liveness_probe(&mut missed, false, 3));
    assert!(!RtcpStack::record_liveness_probe(&mut missed, false, 3));
    assert!(RtcpStack::record_liveness_probe(&mut missed, false, 3));
    assert_eq!(missed, 3);
}

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use url::Url;

async fn wait_dump_frames(
    file: &std::path::Path,
    min_frames: usize,
) -> Vec<crate::DecodedIoDumpFrame> {
    for _ in 0..60 {
        if let Ok(data) = std::fs::read(file)
            && !data.is_empty()
            && let Ok(frames) = decode_io_dump_frames(&data)
            && frames.len() >= min_frames
        {
            return frames;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("dump frames not ready");
}

fn build_stack_context(
    servers: ServerManagerRef,
    tunnel_manager: TunnelManager,
    limiter_manager: LimiterManagerRef,
    stat_manager: StatManagerRef,
    global_process_chains: Option<Arc<GlobalProcessChains>>,
) -> Arc<RtcpStackContext> {
    Arc::new(RtcpStackContext::new(
        servers,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        global_process_chains,
        None,
        None,
    ))
}

async fn build_keep_tunnel_stack(
    id: &str,
    bind: &str,
    keep_tunnels: Vec<&str>,
    tunnel_manager: TunnelManager,
) -> RtcpStack {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config = DeviceDocument::new_by_jwk(id, serde_json::from_value(jwk).unwrap());
    let context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );

    RtcpStack::builder()
        .id(id)
        .bind(bind.to_string())
        .keep_tunnel(keep_tunnels.into_iter().map(str::to_string).collect())
        .device_config(device_config)
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .stack_context(context)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap()
}

fn build_rtcp_identity_config(
    id: &str,
    bind: &str,
    identity: &str,
    roots: &IdentityRoots,
) -> RtcpStackConfig {
    RtcpStackConfig {
        id: id.to_string(),
        protocol: StackProtocol::Rtcp,
        bind: bind.to_string(),
        hook_point: vec![],
        keep_tunnel: vec![],
        on_new_tunnel_hook_point: None,
        identity: Some(identity.to_string()),
        identity_manager: Some(RtcpIdentityManagerConfig {
            public_root_path: Some(roots.public_root.to_string_lossy().to_string()),
            security_root_path: Some(roots.security_root.to_string_lossy().to_string()),
        }),
        key_path: None,
        device_config_path: None,
        device_doc_jwt: None,
        name: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
        peer_identity: RtcpPeerIdentityConfig::default(),
        inbound_admission: RtcpInboundAdmissionConfig::default(),
        liveness: RtcpLivenessConfig::default(),
        limits: RtcpLimitsConfig::default(),
    }
}

fn write_rtcp_identity_files(
    roots: &IdentityRoots,
    identity: &str,
    private_key_pem: &str,
    did_json: Option<&DeviceDocument>,
    device_doc_jwt: Option<&str>,
) {
    let public_dir = roots.public_dir(identity).unwrap();
    let security_dir = roots.security_dir(identity).unwrap();
    std::fs::create_dir_all(&public_dir).unwrap();
    std::fs::create_dir_all(&security_dir).unwrap();
    let private_key_path = roots
        .security_file(
            identity,
            IdentityUsage::Authentication,
            IdentityMaterial::PrivateKey,
        )
        .unwrap();
    std::fs::write(private_key_path, private_key_pem).unwrap();
    if let Some(did_json) = did_json {
        let did_json_path = roots
            .public_file(
                identity,
                IdentityUsage::Authentication,
                IdentityMaterial::DidDocJson(None),
            )
            .unwrap();
        std::fs::write(did_json_path, serde_json::to_string(did_json).unwrap()).unwrap();
    }
    if let Some(device_doc_jwt) = device_doc_jwt {
        let device_doc_jwt_path = roots
            .public_file(
                identity,
                IdentityUsage::Authentication,
                IdentityMaterial::DidDocJwt(Some(DidDocType::Device)),
            )
            .unwrap();
        std::fs::write(device_doc_jwt_path, device_doc_jwt).unwrap();
    }
}

async fn build_factory_context() -> Arc<dyn StackContext> {
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();
    Arc::new(RtcpStackContext::new(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(collection_manager),
        None,
    ))
}

#[tokio::test]
async fn test_rtcp_stack_creation() {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test", serde_json::from_value(jwk).unwrap());

    let result = RtcpStack::builder().build().await;
    assert!(result.is_err());
    let result = RtcpStack::builder()
        .bind("127.0.0.1:2980".to_string())
        .build()
        .await;
    assert!(result.is_err());
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .build()
        .await;
    assert!(result.is_err());
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .build()
        .await;
    assert!(result.is_err());
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .build()
        .await;
    assert!(result.is_err());

    let tunnel_manager = TunnelManager::new();
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            tunnel_manager.clone(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            None,
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            tunnel_manager.clone(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2980".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .connection_manager(ConnectionManager::new())
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            tunnel_manager,
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_rtcp_stack_builder_requires_device_doc_jwt_for_logical_did() {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("logical-test", serde_json::from_value(jwk).unwrap());
    device_config.id = DID::new("web", "logical.example.com");

    let result = RtcpStack::builder()
        .id("logical-test")
        .bind("127.0.0.1:0".to_string())
        .device_config(device_config)
        .private_key(pkcs8_bytes)
        .hook_point(vec![])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;

    let err = result.as_ref().err().unwrap().to_string();
    assert!(err.contains("device_doc_jwt"), "unexpected error: {}", err);
}

#[tokio::test]
async fn test_rtcp_on_new_tunnel_hook_point_rejects_source_device() {
    let on_new_tunnel_hook_point = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        eq ${REQ.source_device_id} "blocked-device" && reject;
        "#;
    let on_new_tunnel_hook_point: ProcessChainConfigs =
        serde_yaml_ng::from_str(on_new_tunnel_hook_point).unwrap();

    let handler = RtcpConnectionHandler::create(
        vec![],
        Some(on_new_tunnel_hook_point),
        build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ),
        None,
        None,
        stream_idle_timeout_from_secs(None),
        connect_timeout_from_secs(None),
    )
    .await
    .unwrap();

    let rejected = handler
        .handle_new_tunnel(
            TunnelEndpoint {
                device_id: "blocked-device".to_string(),
                port: 2981,
                canonical_device_id: None,
                identity_trust: None,
                zone_relation: None,
            },
            "127.0.0.1:41000".parse().unwrap(),
            None,
        )
        .await;
    assert!(rejected.is_err());

    let accepted = handler
        .handle_new_tunnel(
            TunnelEndpoint {
                device_id: "allowed-device".to_string(),
                port: 2981,
                canonical_device_id: None,
                identity_trust: None,
                zone_relation: None,
            },
            "127.0.0.1:41001".parse().unwrap(),
            None,
        )
        .await;
    assert!(accepted.is_ok());
}

#[tokio::test]
async fn test_rtcp_on_new_tunnel_exposes_authenticated_did_and_conn_source() {
    // The handshake-authenticated DID must be visible as the trusted
    // real_source_did, with source_did as the effective-identity alias,
    // alongside the connection-layer source group.
    let on_new_tunnel_hook_point = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        !eq ${REQ.real_source_did} "did:dev:blocked" && !eq ${REQ.conn_source_ip} "10.9.9.9" && return "ok";
        eq ${REQ.source_did} ${REQ.real_source_did} && eq ${REQ.source_device_id} ${REQ.real_source_did} && reject;
        "#;
    let on_new_tunnel_hook_point: ProcessChainConfigs =
        serde_yaml_ng::from_str(on_new_tunnel_hook_point).unwrap();

    let handler = RtcpConnectionHandler::create(
        vec![],
        Some(on_new_tunnel_hook_point),
        build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ),
        None,
        None,
        stream_idle_timeout_from_secs(None),
        connect_timeout_from_secs(None),
    )
    .await
    .unwrap();

    // Matching DID: the second line proves source_did/source_device_id
    // alias the authenticated DID (reject only fires when all eq hold).
    let rejected = handler
        .handle_new_tunnel(
            TunnelEndpoint {
                device_id: "did:dev:blocked".to_string(),
                port: 2981,
                canonical_device_id: None,
                identity_trust: None,
                zone_relation: None,
            },
            "127.0.0.1:41002".parse().unwrap(),
            None,
        )
        .await;
    assert!(rejected.is_err());

    // Same chain keyed on conn_source_ip: proves the connection-layer
    // source group is populated.
    let rejected = handler
        .handle_new_tunnel(
            TunnelEndpoint {
                device_id: "did:dev:other".to_string(),
                port: 2981,
                canonical_device_id: None,
                identity_trust: None,
                zone_relation: None,
            },
            "10.9.9.9:41003".parse().unwrap(),
            None,
        )
        .await;
    assert!(rejected.is_err());

    let accepted = handler
        .handle_new_tunnel(
            TunnelEndpoint {
                device_id: "did:dev:other".to_string(),
                port: 2981,
                canonical_device_id: None,
                identity_trust: None,
                zone_relation: None,
            },
            "127.0.0.1:41004".parse().unwrap(),
            None,
        )
        .await;
    assert!(accepted.is_ok());
}

#[tokio::test]
async fn test_rtcp_stream_source_vars_with_proxy_protocol() {
    // Streams over an authenticated RTCP tunnel expose:
    // - real_source_did / source_did: the handshake-authenticated DID
    // - source_canonical_device_id / source_identity_trust: provenance
    // - conn_source_*: the tunnel peer socket address
    // - real_source_* / source_*: the PROXY-protocol-restored origin
    // - protocol/purpose and destination fields for authorization
    // The chain only forwards when all of them match.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = listener.local_addr().unwrap().port();

    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        eq ${{REQ.real_source_did}} "did:web:peer.example" && eq ${{REQ.source_did}} "did:web:peer.example" && eq ${{REQ.source_canonical_device_id}} "did:dev:peer-key" && eq ${{REQ.source_identity_trust}} "trusted_zone_snapshot" && eq ${{REQ.real_source_ip}} "203.0.113.9" && eq ${{REQ.real_source_port}} "5678" && eq ${{REQ.conn_source_ip}} "127.0.0.1" && eq ${{REQ.conn_source_port}} "52000" && eq ${{REQ.source_ip}} "203.0.113.9" && eq ${{REQ.dest_host}} "service.example" && eq ${{REQ.dest_port}} "80" && eq ${{REQ.protocol}} "tcp" && eq ${{REQ.stream_purpose}} "stream" && forward tcp:///127.0.0.1:{echo_port};
        drop;
"#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();

    let handler = RtcpConnectionHandler::create(
        chains,
        None,
        build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ),
        None,
        None,
        stream_idle_timeout_from_secs(None),
        connect_timeout_from_secs(None),
    )
    .await
    .unwrap();

    let (near, mut far) = tokio::io::duplex(1024);
    far.write_all(b"PROXY TCP4 203.0.113.9 127.0.0.1 5678 80\r\nhello")
        .await
        .unwrap();

    let handle = tokio::spawn(async move {
        handler
            .handle_stream(
                Box::new(near),
                "tcp".to_string(),
                Some("service.example".to_string()),
                80,
                "".to_string(),
                TunnelEndpoint {
                    device_id: "did:web:peer.example".to_string(),
                    port: 2981,
                    canonical_device_id: Some("did:dev:peer-key".to_string()),
                    identity_trust: Some("trusted_zone_snapshot".to_string()),
                    zone_relation: None,
                },
                crate::MutComposedSpeedStat::new(),
                "127.0.0.1:52000".parse().unwrap(),
                "127.0.0.1:2981".parse().unwrap(),
            )
            .await
    });

    let accepted = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("process chain did not forward: source vars not exposed as expected");
    let (mut conn, _) = accepted.unwrap();
    let mut buf = [0u8; 5];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    drop(conn);
    drop(far);
    let _ = handle.await;
}

/// The Node Executor guard of BuckyOS `boot_gateway.yaml`: ACL'd devices
/// reach the executor port, others are rejected, other ports fall through
/// to the generic forward.
#[tokio::test]
async fn test_node_executor_guard_block() {
    let executor = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let exec_port = executor.local_addr().unwrap().port();
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_port = other.local_addr().unwrap().port();
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: setup
      priority: 0
      block: |
        map-create EXECUTOR_ACL;
        map-add EXECUTOR_ACL "did:web:laptop.example" "allow";
    - id: node_executor
      priority: 1
      block: |
        if eq ${{REQ.dest_port}} "{exec_port}" then
          match-include $EXECUTOR_ACL ${{REQ.source_device_id}} || reject;
          forward "tcp:///127.0.0.1:{exec_port}";
        end
    - id: default
      priority: 2
      block: |
        return "forward ${{REQ.protocol}}:///${{REQ.dest_host}}:${{REQ.dest_port}}";
"#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let handler = Arc::new(RtcpConnectionHandler::create(
        chains,
        None,
        build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
        ),
        None,
        None,
        stream_idle_timeout_from_secs(None),
        connect_timeout_from_secs(None),
    )
    .await
    .unwrap());
    let run = |device: &str, host: &str, port: u16| {
        let handler = handler.clone();
        let device = device.to_string();
        let host = host.to_string();
        async move {
            let (near, mut far) = tokio::io::duplex(1024);
            far.write_all(b"hello").await.unwrap();
            let handle = tokio::spawn(async move {
                handler
                    .handle_stream(
                        Box::new(near),
                        "tcp".to_string(),
                        Some(host),
                        port,
                        "".to_string(),
                        TunnelEndpoint {
                            device_id: device,
                            port: 2981,
                            canonical_device_id: None,
                            identity_trust: None,
                            zone_relation: None,
                        },
                        crate::MutComposedSpeedStat::new(),
                        "127.0.0.1:52001".parse().unwrap(),
                        "127.0.0.1:2981".parse().unwrap(),
                    )
                    .await
            });
            (far, handle)
        }
    };

    let (far, handle) = run("did:web:laptop.example", "ood1.example", exec_port).await;
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), executor.accept())
        .await
        .expect("allowed device must reach the executor")
        .unwrap();
    let mut buf = [0u8; 5];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");
    drop((conn, far));
    let _ = handle.await;

    let (far, handle) = run("did:web:stranger.example", "127.0.0.1", exec_port).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), executor.accept()).await.is_err(),
        "a device outside the ACL must not reach the executor"
    );
    drop(far);

    let (far, handle) = run("did:web:stranger.example", "127.0.0.1", other_port).await;
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), other.accept())
        .await
        .expect("other ports keep the generic forward")
        .unwrap();
    conn.read_exact(&mut buf).await.unwrap();
    drop((conn, far));
    let _ = handle.await;
}

/// Replies with the RTCP identity the HTTP layer received in StreamInfo.
struct StreamIdentityHttpServer;

#[async_trait::async_trait]
impl crate::HttpServer for StreamIdentityHttpServer {
    async fn serve_request(
        &self,
        _req: http::Request<
            http_body_util::combinators::BoxBody<hyper::body::Bytes, crate::ServerError>,
        >,
        info: StreamInfo,
    ) -> ServerResult<
        http::Response<
            http_body_util::combinators::BoxBody<hyper::body::Bytes, crate::ServerError>,
        >,
    > {
        use http_body_util::BodyExt;
        let body = format!(
            "{}|{}",
            info.source_device_did.unwrap_or_default(),
            info.source_identity_trust.unwrap_or_default()
        );
        Ok(http::Response::builder()
            .header("Content-Length", body.len())
            .body(
                http_body_util::Full::new(hyper::body::Bytes::from(body))
                    .map_err(|e| match e {})
                    .boxed(),
            )
            .unwrap())
    }

    fn id(&self) -> String {
        "rtcp-identity".to_string()
    }

    fn http_version(&self) -> http::Version {
        http::Version::HTTP_11
    }

    fn http3_port(&self) -> Option<u16> {
        None
    }
}

/// The external-peer guard of BuckyOS `boot_gateway.yaml`: peers outside
/// the local Zone reach only the HTTP gateway (served in-process with the
/// RTCP identity in StreamInfo) and raw TLS; same-Zone peers keep the
/// generic forward.
#[tokio::test]
async fn test_external_peer_guard_block() {
    let tls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls.local_addr().unwrap().port();
    let other = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_port = other.local_addr().unwrap().port();
    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: external
      priority: 1
      block: |
        if !eq ${{REQ.source_zone_relation}} "same_zone" then
          eq ${{REQ.dest_port}} "80" && return --from chain "server rtcp-identity";
          eq ${{REQ.dest_port}} "{tls_port}" && return --from chain "forward tcp:///127.0.0.1:{tls_port}";
          reject;
        end
    - id: default
      priority: 2
      block: |
        return "forward ${{REQ.protocol}}:///${{REQ.dest_host}}:${{REQ.dest_port}}";
"#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Http(Arc::new(StreamIdentityHttpServer)))
        .unwrap();
    let handler = Arc::new(
        RtcpConnectionHandler::create(
            chains,
            None,
            build_stack_context(
                server_manager.clone(),
                TunnelManager::new(),
                Arc::new(DefaultLimiterManager::new()),
                StatManager::new(),
                Some(Arc::new(GlobalProcessChains::new())),
            ),
            None,
            None,
            stream_idle_timeout_from_secs(None),
            connect_timeout_from_secs(None),
        )
        .await
        .unwrap(),
    );
    let run = |relation: &str, port: u16, payload: &'static [u8]| {
        let handler = handler.clone();
        let relation = relation.to_string();
        async move {
            let (near, mut far) = tokio::io::duplex(4096);
            far.write_all(payload).await.unwrap();
            let handle = tokio::spawn(async move {
                handler
                    .handle_stream(
                        Box::new(near),
                        "tcp".to_string(),
                        Some("127.0.0.1".to_string()),
                        port,
                        "".to_string(),
                        TunnelEndpoint {
                            device_id: "did:web:ood1.bob.example".to_string(),
                            port: 2980,
                            canonical_device_id: Some("did:dev:bob-key".to_string()),
                            identity_trust: Some("method_authority_current".to_string()),
                            zone_relation: Some(relation),
                        },
                        crate::MutComposedSpeedStat::new(),
                        "198.51.100.20:52001".parse().unwrap(),
                        "127.0.0.1:2980".parse().unwrap(),
                    )
                    .await
            });
            (far, handle)
        }
    };

    let (mut far, handle) = run(
        "cross_zone",
        80,
        b"GET /kapi/verify-hub HTTP/1.1\r\nHost: alice.example\r\nConnection: close\r\n\r\n",
    )
    .await;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), far.read_to_end(&mut response))
        .await
        .expect("port 80 from another Zone must be served by the HTTP gateway")
        .unwrap();
    let response = String::from_utf8_lossy(&response);
    let _ = handle.await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("did:web:ood1.bob.example|method_authority_current"),
        "the HTTP gateway must receive the RTCP identity: {response}"
    );

    let (far, handle) = run("cross_zone", tls_port, b"hello").await;
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), tls.accept())
        .await
        .expect("raw TLS from another Zone reaches the local TLS entry")
        .unwrap();
    let mut buf = [0u8; 5];
    conn.read_exact(&mut buf).await.unwrap();
    drop((conn, far));
    let _ = handle.await;

    for relation in ["cross_zone", "unknown"] {
        let (far, handle) = run(relation, other_port, b"hello").await;
        let _ = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), other.accept())
                .await
                .is_err(),
            "{relation} peers must not reach other local ports"
        );
        drop(far);
    }

    let (far, handle) = run("same_zone", other_port, b"hello").await;
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), other.accept())
        .await
        .expect("same-Zone peers keep the generic forward")
        .unwrap();
    conn.read_exact(&mut buf).await.unwrap();
    drop((conn, far));
    let _ = handle.await;
}

#[tokio::test]
async fn test_rtcp_stack_reject() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    device_config.iat = chrono::Utc::now().timestamp() as u64;
    device_config.exp = chrono::Utc::now().timestamp() as u64 + 1000;
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2981".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    device_config.iat = chrono::Utc::now().timestamp() as u64;
    device_config.exp = chrono::Utc::now().timestamp() as u64 + 1000;
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2982".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2981/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    let result = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.read(&mut [0; 1024]).await;
    match ret {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("reject should not return application data, got {} bytes", n),
    }

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_rtcp_stack_drop() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2983".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    // assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2984".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2983/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    let result = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.read(&mut [0; 1024]).await;
    match ret {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("drop should not return application data, got {} bytes", n),
    }

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_rtcp_stack_forward() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:2987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2985".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:2987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2986".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let tcp_listener = TcpListener::bind("127.0.0.1:2987").await.unwrap();
        if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 4];
            tcp_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test");
            tcp_stream.write_all("recv".as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2985/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 1);
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;

    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    stream.shutdown().await.unwrap();

    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_rtcp_stack_forward_err() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:12987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2988".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:12987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2989".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2988/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    // assert_eq!(connection_manager.get_all_connection_info().len(), 1);
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;

    assert!(ret.is_err());
}

pub struct MockServer {
    id: String,
}

impl MockServer {
    pub fn new(id: String) -> Self {
        Self { id }
    }
}

#[async_trait::async_trait]
impl StreamServer for MockServer {
    async fn serve_connection(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _info: StreamInfo,
    ) -> ServerResult<()> {
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"test");
        stream.write_all("recv".as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        Ok(())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_rtcp_stack_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2990".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2991".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2990/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    ret.as_ref().unwrap();
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
}

#[tokio::test]
async fn test_rtcp_io_dump_raw_single_roundtrip() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (s1, k1) = generate_ed25519_key();
    let d1 = DeviceDocument::new_by_jwk(
        "test1",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s1)).unwrap(),
    );
    let id1 = d1.id.clone();
    commit_candidate_doc(
        &d1.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d1).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d1.id.to_string().as_str(),
        NameInfo::from_address(d1.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("rtcp_raw.dump");
    let io_dump = create_io_dump_stack_config(
        "rtcp_raw",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let sm1 = Arc::new(ServerManager::new());
    sm1.add_server(Server::Stream(Arc::new(MockServer::new(
        "www.buckyos.com".to_string(),
    ))))
    .unwrap();
    let tm1 = TunnelManager::new();
    let cm = ConnectionManager::new();
    let ctx1 = build_stack_context(
        sm1,
        tm1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack1 = RtcpStack::builder()
        .id("rtcp-dump-1")
        .bind("127.0.0.1:3010".to_string())
        .device_config(d1.clone())
        .private_key(k1)
        .hook_point(chains.clone())
        .connection_manager(cm.clone())
        .stack_context(ctx1)
        .io_dump(io_dump)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack1.start().await.unwrap();

    let (s2, k2) = generate_ed25519_key();
    let d2 = DeviceDocument::new_by_jwk(
        "test2",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s2)).unwrap(),
    );
    commit_candidate_doc(
        &d2.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d2).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d2.id.to_string().as_str(),
        NameInfo::from_address(d2.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let sm2 = Arc::new(ServerManager::new());
    let tm2 = TunnelManager::new();
    let ctx2 = build_stack_context(
        sm2,
        tm2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack2 = RtcpStack::builder()
        .id("rtcp-dump-2")
        .bind("127.0.0.1:3011".to_string())
        .device_config(d2)
        .private_key(k2)
        .hook_point(chains)
        .connection_manager(cm)
        .stack_context(ctx2)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack2.start().await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let url =
        Url::parse(format!("rtcp://{}:3010/test:80", id1.to_host_name()).as_str()).unwrap();
    let mut stream = tm2.open_stream_by_url(&url).await.unwrap();
    stream.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"recv");
    drop(stream);

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"test" && f.download == b"recv")
    );
}

#[tokio::test]
async fn test_rtcp_io_dump_raw_flush_on_upload_limit() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (s1, k1) = generate_ed25519_key();
    let d1 = DeviceDocument::new_by_jwk(
        "test1",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s1)).unwrap(),
    );
    let id1 = d1.id.clone();
    commit_candidate_doc(
        &d1.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d1).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d1.id.to_string().as_str(),
        NameInfo::from_address(d1.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("rtcp_raw_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "rtcp_raw_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("2B"),
        None,
    )
    .await
    .unwrap();
    let sm1 = Arc::new(ServerManager::new());
    sm1.add_server(Server::Stream(Arc::new(MockServer::new(
        "www.buckyos.com".to_string(),
    ))))
    .unwrap();
    let tm1 = TunnelManager::new();
    let cm = ConnectionManager::new();
    let ctx1 = build_stack_context(
        sm1,
        tm1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack1 = RtcpStack::builder()
        .id("rtcp-limit-1")
        .bind("127.0.0.1:3014".to_string())
        .device_config(d1.clone())
        .private_key(k1)
        .hook_point(chains.clone())
        .connection_manager(cm.clone())
        .stack_context(ctx1)
        .io_dump(io_dump)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack1.start().await.unwrap();

    let (s2, k2) = generate_ed25519_key();
    let d2 = DeviceDocument::new_by_jwk(
        "test2",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s2)).unwrap(),
    );
    commit_candidate_doc(
        &d2.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d2).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d2.id.to_string().as_str(),
        NameInfo::from_address(d2.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let sm2 = Arc::new(ServerManager::new());
    let tm2 = TunnelManager::new();
    let ctx2 = build_stack_context(
        sm2,
        tm2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack2 = RtcpStack::builder()
        .id("rtcp-limit-2")
        .bind("127.0.0.1:3015".to_string())
        .device_config(d2)
        .private_key(k2)
        .hook_point(chains)
        .connection_manager(cm)
        .stack_context(ctx2)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack2.start().await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let url =
        Url::parse(format!("rtcp://{}:3014/test:80", id1.to_host_name()).as_str()).unwrap();
    let mut stream = tm2.open_stream_by_url(&url).await.unwrap();
    stream.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"recv");

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"te" && f.download.is_empty())
    );
}

struct MockHttpKeepAliveServer {
    id: String,
}

#[async_trait::async_trait]
impl StreamServer for MockHttpKeepAliveServer {
    async fn serve_connection(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _info: StreamInfo,
    ) -> ServerResult<()> {
        for _ in 0..2 {
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
                if req.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let body = if req.windows(2).any(|w| w == b"/a") {
                b"A"
            } else {
                b"B"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
        Ok(())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_rtcp_io_dump_http_multi_requests_same_connection() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (s1, k1) = generate_ed25519_key();
    let d1 = DeviceDocument::new_by_jwk(
        "test1",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s1)).unwrap(),
    );
    let id1 = d1.id.clone();
    commit_candidate_doc(
        &d1.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d1).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d1.id.to_string().as_str(),
        NameInfo::from_address(d1.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("rtcp_http.dump");
    let io_dump = create_io_dump_stack_config(
        "rtcp_http",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let sm1 = Arc::new(ServerManager::new());
    sm1.add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
        id: "www.buckyos.com".to_string(),
    })))
    .unwrap();
    let tm1 = TunnelManager::new();
    let cm = ConnectionManager::new();
    let ctx1 = build_stack_context(
        sm1,
        tm1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack1 = RtcpStack::builder()
        .id("rtcp-http-1")
        .bind("127.0.0.1:3012".to_string())
        .device_config(d1.clone())
        .private_key(k1)
        .hook_point(chains.clone())
        .connection_manager(cm.clone())
        .stack_context(ctx1)
        .io_dump(io_dump)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack1.start().await.unwrap();

    let (s2, k2) = generate_ed25519_key();
    let d2 = DeviceDocument::new_by_jwk(
        "test2",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s2)).unwrap(),
    );
    commit_candidate_doc(
        &d2.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d2).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d2.id.to_string().as_str(),
        NameInfo::from_address(d2.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let sm2 = Arc::new(ServerManager::new());
    let tm2 = TunnelManager::new();
    let ctx2 = build_stack_context(
        sm2,
        tm2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack2 = RtcpStack::builder()
        .id("rtcp-http-2")
        .bind("127.0.0.1:3013".to_string())
        .device_config(d2)
        .private_key(k2)
        .hook_point(chains)
        .connection_manager(cm)
        .stack_context(ctx2)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack2.start().await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let url =
        Url::parse(format!("rtcp://{}:3012/test:80", id1.to_host_name()).as_str()).unwrap();
    let mut stream = tm2.open_stream_by_url(&url).await.unwrap();
    stream
        .write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let _ = stream.read(&mut tmp).await.unwrap();
    stream
        .write_all(b"GET /b HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let _ = stream.read(&mut tmp).await.unwrap();

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload.starts_with(b"GET /a HTTP/1.1")
                && f.download.starts_with(b"HTTP/1.1 200 OK"))
    );
    assert!(
        frames
            .iter()
            .any(|f| f.upload.starts_with(b"GET /b HTTP/1.1")
                && f.download.starts_with(b"HTTP/1.1 200 OK"))
    );
}

#[tokio::test]
async fn test_rtcp_io_dump_http_flush_on_upload_limit() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (s1, k1) = generate_ed25519_key();
    let d1 = DeviceDocument::new_by_jwk(
        "test1",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s1)).unwrap(),
    );
    let id1 = d1.id.clone();
    commit_candidate_doc(
        &d1.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d1).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d1.id.to_string().as_str(),
        NameInfo::from_address(d1.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("rtcp_http_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "rtcp_http_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("4B"),
        None,
    )
    .await
    .unwrap();
    let sm1 = Arc::new(ServerManager::new());
    sm1.add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
        id: "www.buckyos.com".to_string(),
    })))
    .unwrap();
    let tm1 = TunnelManager::new();
    let cm = ConnectionManager::new();
    let ctx1 = build_stack_context(
        sm1,
        tm1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack1 = RtcpStack::builder()
        .id("rtcp-http-limit-1")
        .bind("127.0.0.1:3016".to_string())
        .device_config(d1.clone())
        .private_key(k1)
        .hook_point(chains.clone())
        .connection_manager(cm.clone())
        .stack_context(ctx1)
        .io_dump(io_dump)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack1.start().await.unwrap();

    let (s2, k2) = generate_ed25519_key();
    let d2 = DeviceDocument::new_by_jwk(
        "test2",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&s2)).unwrap(),
    );
    commit_candidate_doc(
        &d2.id,
        Some(DidDocType::Device),
        &EncodedDocument::JsonLd(serde_json::to_value(&d2).unwrap()),
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        d2.id.to_string().as_str(),
        NameInfo::from_address(d2.id.to_string().as_str(), "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();
    let sm2 = Arc::new(ServerManager::new());
    let tm2 = TunnelManager::new();
    let ctx2 = build_stack_context(
        sm2,
        tm2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack2 = RtcpStack::builder()
        .id("rtcp-http-limit-2")
        .bind("127.0.0.1:3017".to_string())
        .device_config(d2)
        .private_key(k2)
        .hook_point(chains)
        .connection_manager(cm)
        .stack_context(ctx2)
        .security(anonymous_allowed_security())
        .build()
        .await
        .unwrap();
    stack2.start().await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;
    let url =
        Url::parse(format!("rtcp://{}:3016/test:80", id1.to_host_name()).as_str()).unwrap();
    let mut stream = tm2.open_stream_by_url(&url).await.unwrap();
    stream
        .write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let _ = stream.read(&mut tmp).await.unwrap();

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"GET " && f.download.is_empty())
    );
}

#[tokio::test]
async fn test_rudp_stack_reject() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2995".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2996".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2995/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let result = stream
        .send_datagram(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.recv_datagram(&mut [0; 1024]).await;
    assert!(ret.is_err());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_udp_stack_drop() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2997".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2313".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2997/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let result = stream
        .send_datagram(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.recv_datagram(&mut [0; 1024]).await;
    assert!(ret.is_err());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_udp_stack_forward() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:2300";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2998".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:2300";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2999".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let udp_socket = UdpSocket::bind("127.0.0.1:2300").await.unwrap();
        let mut buf = [0; 1024];
        let (n, addr) = udp_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"test");
        let _ = udp_socket.send_to(b"recv", addr).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    });

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2998/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 1);
    let result = stream.send_datagram(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.recv_datagram(&mut buf).await;

    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    drop(stream);

    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_rudp_stack_forward_err() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:22987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2301".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:22987";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2302".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2301/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 1);
    let result = stream.send_datagram(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret =
        tokio::time::timeout(Duration::from_secs(5), stream.recv_datagram(&mut buf)).await;

    assert!(ret.is_err() || ret.unwrap().is_err());
}

#[tokio::test]
async fn test_rtcp_stack_stat_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager1 = TunnelManager::new();
    let limiter_manager1 = Arc::new(DefaultLimiterManager::new());
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        limiter_manager1.clone(),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2322".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2323".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2322/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let mut stream = ret.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
}

#[tokio::test]
async fn test_rtcp_stack_stat_limiter_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit "2B/s" "2B/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager1 = TunnelManager::new();
    let limiter_manager1 = Arc::new(DefaultLimiterManager::new());
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        limiter_manager1.clone(),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2324".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2325".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2324/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let start = Instant::now();
    let mut stream = ret.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_rtcp_stack_stat_group_limiter_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager1 = TunnelManager::new();
    let mut limiter_manager1 = DefaultLimiterManager::new();
    let _ = limiter_manager1.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(2),
        Some(2),
    );
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(limiter_manager1),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2326".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2327".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2326/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let start = Instant::now();
    let mut stream = ret.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_rtcp_stack_stat_group_limiter_server2() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test "10KB/s" "10KB/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager1 = TunnelManager::new();
    let mut limiter_manager1 = DefaultLimiterManager::new();
    let _ = limiter_manager1.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(2),
        Some(2),
    );
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(limiter_manager1),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2328".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2329".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rtcp://{}:2328/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.open_stream_by_url(&url).await;
    assert!(ret.is_ok());
    let start = Instant::now();
    let mut stream = ret.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

struct MockDatagramServer {
    id: String,
}

impl MockDatagramServer {
    pub fn new(id: String) -> Self {
        Self { id }
    }
}

#[async_trait::async_trait]
impl crate::server::DatagramServer for MockDatagramServer {
    async fn serve_datagram(&self, buf: &[u8], _info: DatagramInfo) -> ServerResult<Vec<u8>> {
        assert_eq!(buf, b"test_server");
        Ok("datagram".as_bytes().to_vec())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_rudp_stack_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager1 = TunnelManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2310".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager2 = TunnelManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2311".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2310/test2:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");
}

#[tokio::test]
async fn test_rudp_stack_stat_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager1 = TunnelManager::new();
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(DefaultLimiterManager::new()),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2332".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager2 = TunnelManager::new();
    let stat2 = StatManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        stat2.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2333".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2332/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");

    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 15);
    assert_eq!(test_stat.get_write_sum_size(), 12);

    let url = Url::parse(format!("rudp://{}:2332/udp://test:80", id1.to_host_name()).as_str())
        .unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");
}

#[tokio::test]
async fn test_rudp_stack_stat_limiter_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit "4B/s" "4B/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager1 = TunnelManager::new();
    let limiter_manager1 = DefaultLimiterManager::new();
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(limiter_manager1),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2314".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager2 = TunnelManager::new();
    let stat2 = StatManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        stat2.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2315".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2314/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let start = Instant::now();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");

    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 15);
    assert_eq!(test_stat.get_write_sum_size(), 12);
    assert!(start.elapsed().as_millis() > 4600);
    assert!(start.elapsed().as_millis() < 5200);
}

#[tokio::test]
async fn test_rudp_stack_stat_group_limiter_server() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager1 = TunnelManager::new();
    let mut limiter_manager1 = DefaultLimiterManager::new();
    let _ = limiter_manager1.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(4),
        Some(4),
    );
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(limiter_manager1),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2316".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager2 = TunnelManager::new();
    let stat2 = StatManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        stat2.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2317".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2316/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let start = Instant::now();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");

    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 15);
    assert_eq!(test_stat.get_write_sum_size(), 12);
    assert!(start.elapsed().as_millis() > 4600);
    assert!(start.elapsed().as_millis() < 5000);
}

#[tokio::test]
async fn test_rudp_stack_stat_group_limiter_server2() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let id1 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test "10KB/s" "10KB/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager1 = TunnelManager::new();
    let mut limiter_manager1 = DefaultLimiterManager::new();
    let _ = limiter_manager1.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(4),
        Some(4),
    );
    let stat1 = StatManager::new();
    let connection_manager = ConnectionManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager1.clone(),
        Arc::new(limiter_manager1),
        stat1.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test")
        .bind("127.0.0.1:2318".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack1 = result.unwrap();
    let result = stack1.start().await;
    assert!(result.is_ok());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id2 = device_config.id.clone();
    let did_doc_value = serde_json::to_value(&device_config).unwrap();
    let encoded_doc = EncodedDocument::JsonLd(did_doc_value);
    commit_candidate_doc(
        &device_config.id,
        Some(DidDocType::Device),
        &encoded_doc,
        SourceRef::normal("test"),
    )
    .await
    .unwrap();
    add_nameinfo_cache(
        device_config.id.to_string().as_str(),
        NameInfo::from_address(
            device_config.id.to_string().as_str(),
            "127.0.0.1".parse().unwrap(),
        ),
    )
    .await
    .unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Datagram(Arc::new(MockDatagramServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let tunnel_manager2 = TunnelManager::new();
    let stat2 = StatManager::new();
    let stack_context = build_stack_context(
        server_manager,
        tunnel_manager2.clone(),
        Arc::new(DefaultLimiterManager::new()),
        stat2.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = RtcpStack::builder()
        .id("test2")
        .bind("127.0.0.1:2319".to_string())
        .device_config(device_config.clone())
        .private_key(pkcs8_bytes)
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(stack_context)
        .security(anonymous_allowed_security())
        .build()
        .await;
    assert!(result.is_ok());

    let stack2 = result.unwrap();
    let result = stack2.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let url =
        Url::parse(format!("rudp://{}:2318/test:80", id1.to_host_name()).as_str()).unwrap();
    let ret = tunnel_manager2.create_datagram_client_by_url(&url).await;
    assert!(ret.is_ok());
    let stream = ret.unwrap();
    let start = Instant::now();
    let result = stream.send_datagram(b"test_server").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 8];
    let ret = stream.recv_datagram(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"datagram");

    let test_stat = stat1.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 15);
    assert_eq!(test_stat.get_write_sum_size(), 12);
    assert!(start.elapsed().as_millis() > 4600);
    assert!(start.elapsed().as_millis() < 5000);
}

#[tokio::test]
async fn test_factory() {
    let server_manager = Arc::new(ServerManager::new());
    let global_process_chains = Arc::new(GlobalProcessChains::new());
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();
    let factory = RtcpStackFactory::new(ConnectionManager::new());

    let (signing_key, pkcs8_bytes) = generate_ed25519_key_pair();

    let key_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(key_file.path(), signing_key).unwrap();

    let device_config = DeviceDocument::new_by_jwk(
        "test",
        serde_json::from_value(pkcs8_bytes.clone()).unwrap(),
    );
    let device_doc = serde_json::to_string(&device_config).unwrap();
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), device_doc).unwrap();

    let config = RtcpStackConfig {
        id: "test".to_string(),
        protocol: StackProtocol::Rtcp,
        bind: "127.0.0.1:394".to_string(),
        hook_point: vec![],
        keep_tunnel: vec![],
        on_new_tunnel_hook_point: None,
        identity: None,
        identity_manager: None,
        key_path: Some(key_file.path().to_string_lossy().to_string()),
        device_config_path: None,
        device_doc_jwt: None,
        name: Some("test".to_string()),
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
        peer_identity: RtcpPeerIdentityConfig::default(),
        inbound_admission: RtcpInboundAdmissionConfig::default(),
        liveness: RtcpLivenessConfig::default(),
        limits: RtcpLimitsConfig::default(),
    };

    let stack_context: Arc<dyn StackContext> = Arc::new(RtcpStackContext::new(
        server_manager,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(global_process_chains),
        Some(collection_manager),
        None,
    ));
    let ret = factory
        .create(Arc::new(config), stack_context.clone())
        .await;
    assert!(ret.is_ok());

    let config = RtcpStackConfig {
        id: "test1".to_string(),
        protocol: StackProtocol::Rtcp,
        bind: "127.0.0.1:394".to_string(),
        hook_point: vec![],
        keep_tunnel: vec![],
        on_new_tunnel_hook_point: None,
        identity: None,
        identity_manager: None,
        key_path: Some(key_file.path().to_string_lossy().to_string()),
        device_config_path: Some(config_file.path().to_string_lossy().to_string()),
        device_doc_jwt: None,
        name: Some("test".to_string()),
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
        peer_identity: RtcpPeerIdentityConfig::default(),
        inbound_admission: RtcpInboundAdmissionConfig::default(),
        liveness: RtcpLivenessConfig::default(),
        limits: RtcpLimitsConfig::default(),
    };

    let ret = factory
        .create(Arc::new(config), stack_context.clone())
        .await;
    assert!(ret.is_ok());

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let mut jwt_device_config =
        DeviceDocument::new_by_jwk("test-jwt", serde_json::from_value(pkcs8_bytes).unwrap());
    jwt_device_config.owner = owner_config.id.clone();
    let jwt_device_doc = match jwt_device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };
    let jwt_config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(jwt_config_file.path(), jwt_device_doc).unwrap();

    let config = RtcpStackConfig {
        id: "test2".to_string(),
        protocol: StackProtocol::Rtcp,
        bind: "127.0.0.1:394".to_string(),
        hook_point: vec![],
        keep_tunnel: vec![],
        on_new_tunnel_hook_point: None,
        identity: None,
        identity_manager: None,
        key_path: Some(key_file.path().to_string_lossy().to_string()),
        device_config_path: Some(jwt_config_file.path().to_string_lossy().to_string()),
        device_doc_jwt: None,
        name: Some("test".to_string()),
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
        peer_identity: RtcpPeerIdentityConfig::default(),
        inbound_admission: RtcpInboundAdmissionConfig::default(),
        liveness: RtcpLivenessConfig::default(),
        limits: RtcpLimitsConfig::default(),
    };

    let ret = factory.create(Arc::new(config), stack_context).await;
    assert!(ret.is_ok());
}

#[tokio::test]
async fn test_factory_loads_identity_manager_config() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();
    let device_config = DeviceDocument::new_by_jwk(
        "identity-device",
        serde_json::from_value(public_jwk).unwrap(),
    );
    let identity = device_config.id.to_string();
    write_rtcp_identity_files(
        &roots,
        &identity,
        &private_key_pem,
        Some(&device_config),
        None,
    );

    let factory = RtcpStackFactory::new(ConnectionManager::new());
    let stack_context = build_factory_context().await;
    let config = build_rtcp_identity_config("identity-test", "127.0.0.1:0", &identity, &roots);

    let ret = factory.create(Arc::new(config), stack_context).await;
    assert!(ret.is_ok());
}

#[tokio::test]
async fn test_logical_rtcp_identity_requires_device_doc_jwt() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();
    let mut device_config = DeviceDocument::new_by_jwk(
        "logical-device",
        serde_json::from_value(public_jwk).unwrap(),
    );
    device_config.id = DID::new("web", "logical-device.example.com");
    let identity = device_config.id.to_string();
    write_rtcp_identity_files(
        &roots,
        &identity,
        &private_key_pem,
        Some(&device_config),
        None,
    );

    let config =
        build_rtcp_identity_config("logical-missing-jwt", "127.0.0.1:0", &identity, &roots);
    let ret = load_rtcp_identity_material(&config).await;
    let err = ret.as_ref().err().unwrap().to_string();
    assert!(err.contains("device_doc_jwt"), "unexpected error: {}", err);
}

#[tokio::test]
async fn test_rtcp_identity_rejects_did_url_path_form() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let identity = "did:web:logical-device.example.com:user:alice";
    let config =
        build_rtcp_identity_config("logical-path-did", "127.0.0.1:0", identity, &roots);

    let ret = load_rtcp_identity_material(&config).await;
    let err = ret.as_ref().err().unwrap().to_string();
    assert!(err.contains("hostname-form"), "unexpected error: {}", err);
}

#[tokio::test]
async fn test_logical_rtcp_identity_loads_device_doc_jwt() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let mut device_config = DeviceDocument::new_by_jwk(
        "logical-device",
        serde_json::from_value(public_jwk).unwrap(),
    );
    device_config.id = DID::new("web", "logical-device.example.com");
    device_config.owner = owner_config.id.clone();
    let identity = device_config.id.to_string();
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };
    write_rtcp_identity_files(
        &roots,
        &identity,
        &private_key_pem,
        None,
        Some(&device_doc_jwt),
    );

    let config = build_rtcp_identity_config("logical-jwt", "127.0.0.1:0", &identity, &roots);
    let material = load_rtcp_identity_material(&config).await.unwrap();
    assert_eq!(
        material.device_config.id,
        DID::new("web", "logical-device.example.com")
    );
    assert_eq!(
        material.device_doc_jwt.as_deref(),
        Some(device_doc_jwt.as_str())
    );
}

fn build_legacy_rtcp_identity_config(
    id: &str,
    key_path: &std::path::Path,
    device_config_path: &std::path::Path,
) -> RtcpStackConfig {
    RtcpStackConfig {
        id: id.to_string(),
        protocol: StackProtocol::Rtcp,
        bind: "127.0.0.1:0".to_string(),
        hook_point: vec![],
        keep_tunnel: vec![],
        on_new_tunnel_hook_point: None,
        identity: None,
        identity_manager: None,
        key_path: Some(key_path.to_string_lossy().to_string()),
        device_config_path: Some(device_config_path.to_string_lossy().to_string()),
        device_doc_jwt: None,
        name: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
        peer_identity: RtcpPeerIdentityConfig::default(),
        inbound_admission: RtcpInboundAdmissionConfig::default(),
        liveness: RtcpLivenessConfig::default(),
        limits: RtcpLimitsConfig::default(),
    }
}

// buckyos OOD 布局:did.json(未签名) 与 owner 签名的 device_doc.jwt
// 同目录。legacy 配置只给 device_config_path 时必须能拾取 sibling jwt,
// 否则逻辑名 stack 无法启动(boot_gateway.yaml 回归场景)。
#[tokio::test]
async fn test_legacy_rtcp_identity_loads_sibling_device_doc_jwt() {
    let temp = tempfile::tempdir().unwrap();
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let mut device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(public_jwk).unwrap());
    device_config.id = DID::new("bns", "ood1.alice");
    device_config.owner = owner_config.id.clone();
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    let key_path = temp.path().join("authentication.private.pem");
    std::fs::write(&key_path, &private_key_pem).unwrap();
    let did_json_path = temp.path().join("did.json");
    std::fs::write(
        &did_json_path,
        serde_json::to_string(&device_config).unwrap(),
    )
    .unwrap();
    std::fs::write(temp.path().join("device_doc.jwt"), &device_doc_jwt).unwrap();

    let config =
        build_legacy_rtcp_identity_config("legacy-sibling-jwt", &key_path, &did_json_path);
    let material = load_rtcp_identity_material(&config).await.unwrap();
    assert_eq!(material.device_config.id, DID::new("bns", "ood1.alice"));
    assert_eq!(
        material.device_doc_jwt.as_deref(),
        Some(device_doc_jwt.as_str())
    );
}

// sibling jwt 的 id 与 did.json 不一致时必须被忽略,逻辑名 stack 仍然
// 因缺少可信 jwt 而拒绝启动,不能拿错误身份顶包。
#[tokio::test]
async fn test_legacy_rtcp_identity_ignores_mismatched_sibling_jwt() {
    let temp = tempfile::tempdir().unwrap();
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let mut device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(public_jwk.clone()).unwrap());
    device_config.id = DID::new("bns", "ood1.alice");
    device_config.owner = owner_config.id.clone();

    let mut other_device_config =
        DeviceDocument::new_by_jwk("ood2", serde_json::from_value(public_jwk).unwrap());
    other_device_config.id = DID::new("bns", "ood2.alice");
    other_device_config.owner = owner_config.id.clone();
    let mismatched_jwt = match other_device_config
        .encode(Some(&owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    let key_path = temp.path().join("authentication.private.pem");
    std::fs::write(&key_path, &private_key_pem).unwrap();
    let did_json_path = temp.path().join("did.json");
    std::fs::write(
        &did_json_path,
        serde_json::to_string(&device_config).unwrap(),
    )
    .unwrap();
    std::fs::write(temp.path().join("device_doc.jwt"), &mismatched_jwt).unwrap();

    let config =
        build_legacy_rtcp_identity_config("legacy-mismatch-jwt", &key_path, &did_json_path);
    let err = load_rtcp_identity_material(&config)
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("device_doc_jwt"), "unexpected error: {}", err);
}

// buckyos 落盘的文件名是 device_doc.jwt(而不是 name-client 约定的
// device.jwt),identity 配置也必须能找到它。
#[tokio::test]
async fn test_identity_manager_loads_buckyos_device_doc_jwt_file_name() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let mut device_config = DeviceDocument::new_by_jwk(
        "logical-device",
        serde_json::from_value(public_jwk).unwrap(),
    );
    device_config.id = DID::new("web", "logical-device.example.com");
    device_config.owner = owner_config.id.clone();
    let identity = device_config.id.to_string();
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    write_rtcp_identity_files(&roots, &identity, &private_key_pem, None, None);
    let buckyos_jwt_path = roots
        .public_dir(&identity)
        .unwrap()
        .join(super::BUCKYOS_DEVICE_DOC_JWT_FILE_NAME);
    std::fs::write(buckyos_jwt_path, &device_doc_jwt).unwrap();

    let config =
        build_rtcp_identity_config("buckyos-jwt-name", "127.0.0.1:0", &identity, &roots);
    let material = load_rtcp_identity_material(&config).await.unwrap();
    assert_eq!(
        material.device_config.id,
        DID::new("web", "logical-device.example.com")
    );
    assert_eq!(
        material.device_doc_jwt.as_deref(),
        Some(device_doc_jwt.as_str())
    );
}

#[tokio::test]
async fn test_identity_manager_prefers_device_doc_jwt() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem, public_jwk) = generate_ed25519_key_pair();
    let json_device_config = DeviceDocument::new_by_jwk(
        "json-device",
        serde_json::from_value(public_jwk.clone()).unwrap(),
    );
    let identity = json_device_config.id.to_string();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let mut jwt_device_config =
        DeviceDocument::new_by_jwk("jwt-device", serde_json::from_value(public_jwk).unwrap());
    jwt_device_config.owner = owner_config.id.clone();
    let device_doc_jwt = match jwt_device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    write_rtcp_identity_files(
        &roots,
        &identity,
        &private_key_pem,
        Some(&json_device_config),
        Some(&device_doc_jwt),
    );
    let config = build_rtcp_identity_config("identity-jwt", "127.0.0.1:0", &identity, &roots);

    let material = load_rtcp_identity_material(&config).await.unwrap();
    assert_eq!(material.device_config.name, "jwt-device");
    assert_eq!(
        material.device_doc_jwt.as_deref(),
        Some(device_doc_jwt.as_str())
    );
}

#[tokio::test]
async fn test_prepare_update_rejects_identity_switch() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (private_key_pem1, public_jwk1) = generate_ed25519_key_pair();
    let device_config1 =
        DeviceDocument::new_by_jwk("device-1", serde_json::from_value(public_jwk1).unwrap());
    let identity1 = device_config1.id.to_string();
    write_rtcp_identity_files(
        &roots,
        &identity1,
        &private_key_pem1,
        Some(&device_config1),
        None,
    );

    let (private_key_pem2, public_jwk2) = generate_ed25519_key_pair();
    let device_config2 =
        DeviceDocument::new_by_jwk("device-2", serde_json::from_value(public_jwk2).unwrap());
    let identity2 = device_config2.id.to_string();
    write_rtcp_identity_files(
        &roots,
        &identity2,
        &private_key_pem2,
        Some(&device_config2),
        None,
    );

    let factory = RtcpStackFactory::new(ConnectionManager::new());
    let stack_context = build_factory_context().await;
    let config1 =
        build_rtcp_identity_config("identity-update", "127.0.0.1:0", &identity1, &roots);
    let stack = factory
        .create(Arc::new(config1), stack_context)
        .await
        .unwrap();

    let config2 =
        build_rtcp_identity_config("identity-update", "127.0.0.1:0", &identity2, &roots);
    let ret = stack.prepare_update(Arc::new(config2), None).await;
    assert!(ret.is_err());
}

/// Run alone with `--ignored --exact --nocapture --test-threads=1`.
/// For relays requiring a registered identity, set RTCP_LIVE_IDENTITY,
/// RTCP_LIVE_PUBLIC_ROOT and RTCP_LIVE_SECURITY_ROOT. Identity material is
/// read through the production loader; this test never writes those roots.
/// Without these variables, use a fresh in-memory did:dev identity, which
/// an anonymous-rejecting relay is expected to reject.
#[tokio::test]
#[ignore = "requires real jp01.buckyos.ai access and an identity admitted by the relay"]
async fn test_live_jp01_keep_tunnel() {
    use crate::tunnel_url_status::{TunnelUrlState, TunnelUrlStatusSource};

    assert!(
        name_client::GLOBAL_NAME_CLIENT.get().is_none(),
        "run this live test alone so no previous test can supply a resolver or cache"
    );
    let _ = fern::Dispatch::new()
        .level(log::LevelFilter::Warn)
        .level_for("name_client::web_provider", log::LevelFilter::Debug)
        .level_for("cyfs_gateway_lib::rtcp", log::LevelFilter::Info)
        .chain(std::io::stderr())
        .apply();
    // The production HTTPS/DNS providers remain real; only cache storage
    // is in memory, and the unrelated local Zone locker is disabled.
    init_name_lib_for_test(&HashMap::new()).await.unwrap();

    let port_reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = port_reservation.local_addr().unwrap().to_string();
    let (device_config, private_key, device_doc_jwt) =
        match std::env::var("RTCP_LIVE_IDENTITY") {
            Ok(identity) => {
                let roots = IdentityRoots::new(
                    std::env::var("RTCP_LIVE_PUBLIC_ROOT")
                        .expect("RTCP_LIVE_PUBLIC_ROOT is required with RTCP_LIVE_IDENTITY")
                        .into(),
                    std::env::var("RTCP_LIVE_SECURITY_ROOT")
                        .expect("RTCP_LIVE_SECURITY_ROOT is required with RTCP_LIVE_IDENTITY")
                        .into(),
                );
                let config = build_rtcp_identity_config(
                    "live-jp01-keep-tunnel",
                    &bind,
                    &identity,
                    &roots,
                );
                let material = load_rtcp_identity_material(&config).await.unwrap();
                (
                    material.device_config,
                    material.private_key,
                    material.device_doc_jwt,
                )
            }
            Err(std::env::VarError::NotPresent) => {
                let (signing_key, private_key) = generate_ed25519_key();
                let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
                let device = DeviceDocument::new_by_jwk(
                    "live-jp01-keep-tunnel",
                    serde_json::from_value(jwk).unwrap(),
                );
                (device, private_key, None)
            }
            Err(err) => panic!("invalid RTCP_LIVE_IDENTITY: {err}"),
        };
    eprintln!(
        "live keep-tunnel: local={} remote=jp01.buckyos.ai:2980 bind={bind}",
        device_config.id.to_string()
    );
    let tunnel_manager = TunnelManager::new();
    let context = build_stack_context(
        Arc::new(ServerManager::new()),
        tunnel_manager.clone(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let mut security = crate::RtcpSecurityConfig::default();
    // Preserve authority-current and all admission defaults. Three real
    // keep-tunnel probes span at least 30 seconds with this interval.
    security.liveness.ping_interval_secs = 15;
    let mut builder = RtcpStack::builder()
        .id("live-jp01-keep-tunnel")
        .bind(bind)
        .keep_tunnel(vec!["jp01.buckyos.ai:2980".to_string()])
        .device_config(device_config)
        .private_key(private_key)
        .hook_point(vec![])
        .stack_context(context)
        .security(security);
    if let Some(jwt) = device_doc_jwt {
        builder = builder.device_doc_jwt(jwt);
    }
    let stack = builder.build().await.unwrap();
    let url = Url::parse("rtcp://jp01.buckyos.ai:2980").unwrap();
    let normalized = crate::tunnel_url_status::normalize_tunnel_url(&url);
    drop(port_reservation);
    stack.start().await.unwrap();

    // Observe the actual background keep-tunnel task. Calling probe_url
    // here would allow a manual probe to masquerade as keep-tunnel health.
    let outcome = tokio::time::timeout(Duration::from_secs(90), async {
        let mut last_observed_at = None;
        let mut successful_rounds = 0;
        let mut last_success_count = 0;
        let mut first_success_at: Option<Instant> = None;
        let mut first_tunnel_key = None;
        loop {
            let history = tunnel_manager
                .list_tunnel_url_history()
                .await
                .into_iter()
                .find(|entry| entry.normalized_url == normalized)
                .ok_or_else(|| "keep-tunnel history disappeared".to_string())?;
            let status = &history.current;
            if status.source == TunnelUrlStatusSource::KeepAlive
                && last_observed_at != Some(status.observed_at_ms)
            {
                last_observed_at = Some(status.observed_at_ms);
                eprintln!(
                    "live keep-tunnel: observed_at_ms={} state={} rtt_ms={:?} successes={} failures={} reason={:?}",
                    status.observed_at_ms,
                    status.state.as_str(),
                    status.rtt_ms,
                    history.success_count,
                    history.failure_count,
                    status.failure_reason
                );
                if status.state != TunnelUrlState::Reachable {
                    return Err(format!(
                        "keep-tunnel is not reachable: {:?}",
                        status.failure_reason
                    ));
                }
                if status.rtt_ms.is_none()
                    || status.runtime_tunnel_key.is_none()
                    || !history.pinned
                    || history.success_count <= last_success_count
                {
                    return Err(
                        "keep-tunnel observation lacks new Pong RTT, tunnel key or pin".to_string(),
                    );
                }
                last_success_count = history.success_count;
                if successful_rounds == 0 {
                    first_success_at = Some(Instant::now());
                    first_tunnel_key = status.runtime_tunnel_key.clone();
                } else if status.runtime_tunnel_key != first_tunnel_key {
                    return Err(
                        "keep-tunnel changed its remote identity while under observation".to_string(),
                    );
                }
                successful_rounds += 1;
            }
            if successful_rounds >= 3
                && first_success_at
                    .is_some_and(|start| start.elapsed() >= Duration::from_secs(30))
            {
                return Ok::<_, String>(successful_rounds);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    // Clean up the live connection on both success and failure, before
    // asserting, and verify that the task released its history pin.
    let final_history = tunnel_manager.list_tunnel_url_history().await;
    let shutdown = tokio::time::timeout(Duration::from_secs(10), stack.shutdown()).await;
    assert!(shutdown.is_ok(), "live keep-tunnel shutdown timed out");
    assert!(stack.keep_tunnel_tasks.lock().unwrap().is_empty());
    assert!(
        tunnel_manager
            .list_tunnel_url_history()
            .await
            .into_iter()
            .all(|entry| !entry.pinned)
    );
    match outcome {
        Ok(Ok(rounds)) => eprintln!(
            "live keep-tunnel passed: {rounds} Pong-confirmed rounds over at least 30 seconds"
        ),
        Ok(Err(err)) => panic!("live keep-tunnel failed: {err}"),
        Err(_) => panic!("live keep-tunnel timed out; final history: {final_history:?}"),
    }
}

#[tokio::test]
async fn test_keep_tunnel_shutdown_releases_pin() {
    let tunnel_manager = TunnelManager::new();
    let stack = build_keep_tunnel_stack(
        "keep-tunnel-shutdown",
        "127.0.0.1:0",
        vec!["peer.example"],
        tunnel_manager.clone(),
    )
    .await;
    let url = Url::parse("rtcp://peer.example").unwrap();
    let normalized = crate::tunnel_url_status::normalize_tunnel_url(&url);

    stack.start().await.unwrap();
    assert!(
        tunnel_manager
            .list_tunnel_url_history()
            .await
            .into_iter()
            .find(|entry| entry.normalized_url == normalized)
            .unwrap()
            .pinned
    );

    tokio::time::timeout(Duration::from_secs(2), stack.shutdown())
        .await
        .expect("keep-tunnel shutdown timed out");
    assert!(stack.keep_tunnel_tasks.lock().unwrap().is_empty());
    assert!(stack.rtcp_ref.lock().unwrap().is_none());
    assert!(
        !tunnel_manager
            .list_tunnel_url_history()
            .await
            .into_iter()
            .find(|entry| entry.normalized_url == normalized)
            .unwrap()
            .pinned
    );
}

#[tokio::test]
async fn test_keep_tunnel_reload_diff_is_idempotent() {
    let tunnel_manager = TunnelManager::new();
    let stack = build_keep_tunnel_stack(
        "keep-tunnel-diff",
        "127.0.0.1:0",
        vec!["peer-a"],
        tunnel_manager.clone(),
    )
    .await;
    stack.start().await.unwrap();

    stack.apply_keep_tunnels(vec!["peer-b".to_string()]).await;
    {
        let tasks = stack.keep_tunnel_tasks.lock().unwrap();
        assert_eq!(tasks.len(), 1);
        assert!(tasks.contains_key("peer-b"));
        assert!(!tasks.contains_key("peer-a"));
    }

    let old_url = Url::parse("rtcp://peer-a").unwrap();
    let new_url = Url::parse("rtcp://peer-b").unwrap();
    let history = tunnel_manager.list_tunnel_url_history().await;
    assert!(
        !history
            .iter()
            .find(|entry| {
                entry.normalized_url == crate::tunnel_url_status::normalize_tunnel_url(&old_url)
            })
            .unwrap()
            .pinned
    );
    assert!(
        history
            .iter()
            .find(|entry| {
                entry.normalized_url == crate::tunnel_url_status::normalize_tunnel_url(&new_url)
            })
            .unwrap()
            .pinned
    );

    stack
        .apply_keep_tunnels(vec!["peer-b".to_string(), "peer-c".to_string()])
        .await;
    assert_eq!(stack.keep_tunnel_tasks.lock().unwrap().len(), 2);

    // Re-applying the same configuration must not create duplicate
    // keep-tunnel tasks or extra URL-pin owners.
    stack
        .apply_keep_tunnels(vec!["peer-b".to_string(), "peer-c".to_string()])
        .await;
    assert_eq!(stack.keep_tunnel_tasks.lock().unwrap().len(), 2);
    let peer_b_history = tunnel_manager
        .list_tunnel_url_history()
        .await
        .into_iter()
        .find(|entry| {
            entry.normalized_url == crate::tunnel_url_status::normalize_tunnel_url(&new_url)
        })
        .unwrap();
    assert!(peer_b_history.pinned);

    stack.shutdown().await;
    let history = tunnel_manager.list_tunnel_url_history().await;
    for tunnel in ["rtcp://peer-b", "rtcp://peer-c"] {
        let url = Url::parse(tunnel).unwrap();
        assert!(
            !history
                .iter()
                .find(|entry| {
                    entry.normalized_url == crate::tunnel_url_status::normalize_tunnel_url(&url)
                })
                .unwrap()
                .pinned
        );
    }
}

#[tokio::test]
async fn test_concurrent_keep_tunnel_updates_do_not_orphan_tasks_or_pins() {
    let tunnel_manager = TunnelManager::new();
    let stack = build_keep_tunnel_stack(
        "keep-tunnel-concurrent-update",
        "127.0.0.1:0",
        vec!["peer-old"],
        tunnel_manager.clone(),
    )
    .await;
    stack.start().await.unwrap();

    let _ = tokio::join!(
        stack.apply_keep_tunnels(vec!["peer-new".to_string()]),
        stack.apply_keep_tunnels(vec!["peer-new".to_string()]),
    );

    assert_eq!(stack.keep_tunnel_tasks.lock().unwrap().len(), 1);
    assert!(
        stack
            .keep_tunnel_tasks
            .lock()
            .unwrap()
            .contains_key("peer-new")
    );

    stack.shutdown().await;
    let normalized =
        crate::tunnel_url_status::normalize_tunnel_url(&Url::parse("rtcp://peer-new").unwrap());
    assert!(
        !tunnel_manager
            .list_tunnel_url_history()
            .await
            .into_iter()
            .find(|entry| entry.normalized_url == normalized)
            .unwrap()
            .pinned
    );
}

#[tokio::test]
async fn test_keep_tunnel_rollback_preserves_running_tasks() {
    let tunnel_manager = TunnelManager::new();
    let stack = build_keep_tunnel_stack(
        "keep-tunnel-rollback",
        "127.0.0.1:0",
        vec!["peer-old"],
        tunnel_manager.clone(),
    )
    .await;
    stack.start().await.unwrap();

    *stack.prepare_keep_tunnel.lock().unwrap() = Some(vec!["peer-new".to_string()]);
    stack.rollback_update().await;

    let tasks = stack.keep_tunnel_tasks.lock().unwrap();
    assert_eq!(tasks.len(), 1);
    assert!(tasks.contains_key("peer-old"));
    assert!(!tasks.contains_key("peer-new"));
    drop(tasks);

    let old_url = Url::parse("rtcp://peer-old").unwrap();
    let new_url = Url::parse("rtcp://peer-new").unwrap();
    let history = tunnel_manager.list_tunnel_url_history().await;
    assert!(
        history
            .iter()
            .find(|entry| {
                entry.normalized_url == crate::tunnel_url_status::normalize_tunnel_url(&old_url)
            })
            .unwrap()
            .pinned
    );
    assert!(history.iter().all(|entry| {
        entry.normalized_url != crate::tunnel_url_status::normalize_tunnel_url(&new_url)
    }));

    stack.shutdown().await;
}

#[tokio::test]
async fn test_keep_tunnel_shutdown_releases_bind_for_replacement() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind = probe.local_addr().unwrap().to_string();
    drop(probe);

    let tunnel_manager = TunnelManager::new();
    let old_stack = build_keep_tunnel_stack(
        "keep-tunnel-old-bind",
        &bind,
        vec!["peer-old"],
        tunnel_manager.clone(),
    )
    .await;
    old_stack.start().await.unwrap();
    let _open = TcpStream::connect(&bind).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    old_stack.shutdown().await;

    let replacement = build_keep_tunnel_stack(
        "keep-tunnel-new-bind",
        &bind,
        vec!["peer-new"],
        tunnel_manager,
    )
    .await;
    replacement
        .start()
        .await
        .expect("replacement stack must reuse the released bind address");
    replacement.shutdown().await;
}

#[tokio::test]
async fn test_stack_manager_removal_shuts_down_keep_tunnel_stack() {
    let tunnel_manager = TunnelManager::new();
    let stack = Arc::new(
        build_keep_tunnel_stack(
            "keep-tunnel-manager-removal",
            "127.0.0.1:0",
            vec!["peer-removal"],
            tunnel_manager.clone(),
        )
        .await,
    );
    let url = Url::parse("rtcp://peer-removal").unwrap();
    let normalized = crate::tunnel_url_status::normalize_tunnel_url(&url);
    let manager = StackManager::new();
    manager.add_stack(stack.clone()).unwrap();
    manager.start().await.unwrap();

    manager.retain_with_shutdown(|_| false).await;
    assert!(manager.get_stack("keep-tunnel-manager-removal").is_none());
    assert!(stack.keep_tunnel_tasks.lock().unwrap().is_empty());
    assert!(stack.rtcp_ref.lock().unwrap().is_none());
    assert!(
        !tunnel_manager
            .list_tunnel_url_history()
            .await
            .into_iter()
            .find(|entry| entry.normalized_url == normalized)
            .unwrap()
            .pinned
    );
}

#[test]
fn test_sanitize_keep_tunnels() {
    assert_eq!(
        sanitize_keep_tunnels(&[
            "did:1".to_string(),
            " did:2 ".to_string(),
            "".to_string(),
            "did:1".to_string(),
        ]),
        vec!["did:1".to_string(), "did:2".to_string()]
    );
}

#[test]
fn test_validate_keep_tunnels_rejects_invalid_url() {
    let result = validate_keep_tunnels(&["peer with spaces".to_string()]);
    assert!(result.is_err());
}

#[tokio::test]
async fn rebuilt_rtcp_hooks_are_independent_of_in_flight_streams() {
    let context = build_stack_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let script = |value: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: run\n      block: return --from lib \"{value}\";\n"
        )).unwrap()
    };
    let first = RtcpConnectionHandler::create(
        script("old"),
        None,
        context.clone(),
        None,
        None,
        stream_idle_timeout_from_secs(None),
        connect_timeout_from_secs(None),
    )
    .await
    .unwrap();
    let pending = first.executor.fork();
    let second = first
        .rebuild_with_hook_point(script("new"), Some(script("tunnel")), context, None)
        .await
        .unwrap();
    assert!(first.on_new_tunnel_executor.is_none());
    let tunnel = second.on_new_tunnel_executor.as_ref().unwrap();
    for (fork, expected) in [
        (second.executor.fork(), "new"),
        (tunnel.fork(), "tunnel"),
        (pending, "old"),
    ] {
        let result = fork.execute_lib().await.unwrap();
        assert_eq!(result.value_ref().as_str(), Some(expected));
    }
}
