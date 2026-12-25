use super::*;
use crate::rtcp::AsyncStreamWithDatagram;
use crate::rtcp::rtcp::RTcp;
use crate::{TunnelBuilder, TunnelEndpoint, TunnelResult};
use buckyos_kit::AsyncStream;
use jsonwebtoken::EncodingKey;
use name_lib::{DID, DIDDocumentTrait};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};

fn test_tunnel(seed: u8) -> (RTcpTunnel, tokio::io::DuplexStream) {
    test_tunnel_with_limits(seed, &RtcpLimitsConfig::default())
}

#[tokio::test]
async fn open_stream_budget_expires_without_open_response_and_cleans_waiter() {
    let (mut tunnel, _peer) = test_tunnel(124);
    tunnel.can_direct = true;
    tunnel.peer_addr = Some(Arc::new(std::sync::Mutex::new(
        "127.0.0.1:9".parse().unwrap(),
    )));

    let started = Instant::now();
    let error = tunnel
        .open_stream_by_dest_with_timeout(443, None, Duration::from_millis(50))
        .await
        .err()
        .expect("silent peer must not open a stream");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(tunnel.open_resp_waiters.lock().await.is_empty());
}

#[tokio::test]
async fn datagram_budget_expires_without_ropen_response_and_cleans_slot() {
    let (mut tunnel, _peer) = test_tunnel(125);
    tunnel.peer_addr = Some(Arc::new(std::sync::Mutex::new(
        "127.0.0.1:9".parse().unwrap(),
    )));

    let error = tunnel
        .create_datagram_client_by_dest_with_timeout(53, None, Duration::from_millis(50))
        .await
        .err()
        .expect("silent peer must not open a datagram stream");
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert!(tunnel.ropen_resp_waiters.lock().await.is_empty());
    assert!(tunnel.pending_wait_stream_keys.lock().await.is_empty());
}

#[tokio::test]
async fn established_stream_releases_pending_build_quota_before_listener_finishes() {
    let mut limits = RtcpLimitsConfig::default();
    limits.max_pending_stream_builds_per_tunnel = 1;
    let (tunnel, _peer) = test_tunnel_with_limits(128, &limits);
    let stream_id = "00112233445566778899aabbccddeeff";
    let real_key = format!("{}_{}", tunnel.this_device.to_string(), stream_id);
    let permit = tunnel.admit_inbound_stream_build(stream_id).await.unwrap();
    tunnel.register_wait_stream(&real_key).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    tunnel
        .build_helper
        .notify_ropen_stream(server, &real_key)
        .await;
    let task_tunnel = tunnel.clone();
    let task = tokio::spawn(async move {
        task_tunnel
            .finish_open(
                RTcpOpenPackage::new(
                    1,
                    stream_id.to_string(),
                    Some(StreamPurpose::Datagram),
                    53,
                    None,
                ),
                real_key,
                permit,
            )
            .await
    });
    let next = tokio::time::timeout(
        Duration::from_secs(1),
        tunnel.inbound_build_slots.clone().acquire_owned(),
    )
    .await
    .expect("established stream must release its build slot")
    .unwrap();
    assert!(
        !task.is_finished(),
        "datagram listener should still be waiting for traffic"
    );
    drop(next);
    task.abort();
    let _ = task.await;
}

async fn answer_stream_admissions(tunnel: RTcpTunnel, codes: Vec<u32>) {
    for code in codes {
        loop {
            let sender = if tunnel.can_direct {
                let mut waiters = tunnel.open_resp_waiters.lock().await;
                waiters
                    .keys()
                    .next()
                    .copied()
                    .and_then(|key| waiters.remove(&key))
            } else {
                let mut waiters = tunnel.ropen_resp_waiters.lock().await;
                waiters
                    .keys()
                    .next()
                    .copied()
                    .and_then(|key| waiters.remove(&key))
            };
            if let Some(sender) = sender {
                let _ = sender.send(code);
                break;
            }
            tokio::task::yield_now().await;
        }
    }
}

#[tokio::test]
async fn stream_admission_backoff_retries_only_busy_responses() {
    for direct in [false, true] {
        let (mut tunnel, _peer) = test_tunnel(126);
        tunnel.can_direct = direct;
        tunnel.peer_addr = Some(Arc::new(std::sync::Mutex::new(
            "127.0.0.1:9".parse().unwrap(),
        )));
        let peer = tokio::spawn(answer_stream_admissions(
            tunnel.clone(),
            vec![
                OPEN_RESULT_RATE_LIMITED,
                OPEN_RESULT_QUOTA,
                OPEN_RESULT_AUTHORIZATION_REJECTED,
            ],
        ));
        let started = Instant::now();
        let error = tunnel
            .open_stream_by_dest_with_timeout(443, None, Duration::from_secs(1))
            .await
            .err()
            .unwrap();
        peer.await.unwrap();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        assert!(started.elapsed() >= Duration::from_millis(75));
        assert_eq!(tunnel.used_stream_ids.lock().await.len(), 3);
        assert!(tunnel.open_resp_waiters.lock().await.is_empty());
        assert!(tunnel.ropen_resp_waiters.lock().await.is_empty());
        assert!(tunnel.pending_wait_stream_keys.lock().await.is_empty());
    }
}

#[tokio::test]
async fn stream_admission_backoff_preserves_timeout_and_cleans_waiters() {
    for direct in [false, true] {
        let (mut tunnel, _peer) = test_tunnel(127);
        tunnel.can_direct = direct;
        tunnel.peer_addr = Some(Arc::new(std::sync::Mutex::new(
            "127.0.0.1:9".parse().unwrap(),
        )));
        let peer = tokio::spawn(answer_stream_admissions(
            tunnel.clone(),
            vec![OPEN_RESULT_RATE_LIMITED],
        ));
        let started = Instant::now();
        let error = tunnel
            .open_stream_by_dest_with_timeout(443, None, Duration::from_millis(10))
            .await
            .err()
            .unwrap();
        peer.await.unwrap();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(tunnel.used_stream_ids.lock().await.len(), 1);
        assert!(tunnel.open_resp_waiters.lock().await.is_empty());
        assert!(tunnel.ropen_resp_waiters.lock().await.is_empty());
        assert!(tunnel.pending_wait_stream_keys.lock().await.is_empty());
    }
}

fn security_with_limits(limits: &RtcpLimitsConfig) -> RtcpSecurityConfig {
    RtcpSecurityConfig {
        limits: limits.clone(),
        ..Default::default()
    }
}

fn test_tunnel_with_limits(
    seed: u8,
    limits: &RtcpLimitsConfig,
) -> (RTcpTunnel, tokio::io::DuplexStream) {
    test_tunnel_with_runtime_tasks(seed, limits, std::sync::Weak::new())
}

fn test_tunnel_with_runtime_tasks(
    seed: u8,
    limits: &RtcpLimitsConfig,
    runtime_tasks: std::sync::Weak<RTcpRuntimeTasks>,
) -> (RTcpTunnel, tokio::io::DuplexStream) {
    let (bearing, peer) = tokio::io::duplex(64 * 1024);
    let bearing: RTcpBearingStream = Box::new(bearing);
    let encrypted_stream = EncryptedStream::new(
        bearing,
        &[seed; 32],
        &[seed.wrapping_add(1); 16],
        EncryptionRole::Initiator,
    );
    let remote_stack = RTcpTargetStackEP {
        did: DID::new("dev", "rtcp-map-test-peer"),
        stack_port: DEFAULT_RTCP_STACK_PORT,
        explicit_port: true,
        bootstrap_stream_url: None,
    };
    (
        RTcpTunnel::new(
            RTcpStreamBuildHelper::new(),
            DID::new("dev", "rtcp-map-test-local"),
            &remote_stack,
            RtcpAddressResolutionContext::without_device_info(
                remote_stack.did.clone(),
                ResolveIpTargetKind::Unknown,
                ResolveIpZoneRelation::Unknown,
            ),
            false,
            encrypted_stream,
            None,
            None,
            [seed; 32],
            &security_with_limits(limits),
            Arc::new(MockRTcpListener::new()),
            runtime_tasks,
        ),
        peer,
    )
}

fn assert_device_info_disabled(
    context: &RtcpAddressResolutionContext,
    target_kind: ResolveIpTargetKind,
    zone_relation: ResolveIpZoneRelation,
) {
    assert_eq!(context.options.target_kind(), target_kind);
    assert_eq!(context.options.zone_relation(), zone_relation);
    assert!(matches!(
        context.options.device_info_policy(),
        DeviceInfoPolicy::Disabled
    ));
}

#[test]
fn address_resolution_scope_requires_verified_same_zone_device_relation() {
    let owner_did = DID::from_str("did:web:owner.scope.test").unwrap();
    let local_zone_did = DID::from_str("did:web:zone.scope.test").unwrap();
    let target_did = DID::from_str("did:web:device.scope.test").unwrap();
    let mut inner = RTcpInner::new(
        DID::new("dev", "scope-local"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.this_owner_did = Some(owner_did.clone());
    inner.this_zone_did = Some(local_zone_did.clone());

    let (mut same_zone_device, _) = test_device_config("scope-same-zone");
    same_zone_device.owner = owner_did.clone();
    same_zone_device.zone_did = Some(local_zone_did.clone());
    let same_zone_context = inner.address_resolution_for_document(
        &target_did,
        &ResolvedHandshakeDocument::Device(same_zone_device.clone()),
    );
    assert_eq!(
        same_zone_context.options.target_kind(),
        ResolveIpTargetKind::Device
    );
    assert_eq!(
        same_zone_context.options.zone_relation(),
        ResolveIpZoneRelation::SameZone
    );
    match same_zone_context.options.device_info_policy() {
        DeviceInfoPolicy::VerifiedSameZone(evidence) => {
            assert_eq!(evidence.target_did(), &target_did);
            assert_eq!(evidence.zone_did(), &local_zone_did);
            assert_eq!(
                evidence.source(),
                SameZoneEvidenceSource::VerifiedHandshakeIdentity
            );
        }
        DeviceInfoPolicy::Disabled => panic!("verified same-zone device must allow Info"),
    }

    let mut cross_zone_device = same_zone_device.clone();
    cross_zone_device.zone_did = Some(DID::from_str("did:web:other-zone.scope.test").unwrap());
    let cross_zone_context = inner.address_resolution_for_document(
        &target_did,
        &ResolvedHandshakeDocument::Device(cross_zone_device),
    );
    assert_device_info_disabled(
        &cross_zone_context,
        ResolveIpTargetKind::Device,
        ResolveIpZoneRelation::CrossZone,
    );

    let mut unknown_zone_device = same_zone_device;
    unknown_zone_device.zone_did = None;
    let unknown_context = inner.address_resolution_for_document(
        &target_did,
        &ResolvedHandshakeDocument::Device(unknown_zone_device),
    );
    assert_device_info_disabled(
        &unknown_context,
        ResolveIpTargetKind::Device,
        ResolveIpZoneRelation::Unknown,
    );

    let (zone_signing_key, _) = generate_ed25519_key();
    let zone_jwk = serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&zone_signing_key))
        .expect("test zone JWK");
    let remote_zone_did = DID::from_str("did:web:sn.remote-zone.scope.test").unwrap();
    let remote_zone_document = ZoneDocument::new(remote_zone_did.clone(), owner_did, zone_jwk);
    let zone_context = inner.address_resolution_for_document(
        &remote_zone_did,
        &ResolvedHandshakeDocument::Zone(remote_zone_document),
    );
    assert_device_info_disabled(
        &zone_context,
        ResolveIpTargetKind::Zone,
        ResolveIpZoneRelation::CrossZone,
    );
}

#[test]
fn sn_nat_filter_requires_a_remote_zone_and_explicit_gateway_topology() {
    let target = DID::new("web", "remote.example");
    let (mut device, _) = test_device_config("ood1");
    let mut zone = ZoneDocument::new(
        target.clone(),
        device.owner.clone(),
        device.get_default_key().unwrap(),
    );
    zone.oods = vec!["ood1".parse().unwrap()];
    zone.sn = Some("sn.example".into());
    let mut inner = RTcpInner::new(
        DID::new("dev", "local"),
        "127.0.0.1:0".into(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let filtered = |inner: &RTcpInner, zone: &ZoneDocument| {
        inner
            .address_resolution_for_document(
                &target,
                &ResolvedHandshakeDocument::Zone(zone.clone()),
            )
            .sn_nat_direct_ipv4
            .is_some()
    };
    device.net_id = Some("nat".into());
    zone.devices.insert("ood1".into(), device.clone());
    assert!(!filtered(&inner, &zone));
    inner.this_zone_did = Some(target.clone());
    assert!(!filtered(&inner, &zone));
    inner.this_zone_did = Some(DID::new("web", "local.example"));
    assert!(filtered(&inner, &zone));
    assert!(
        inner
            .address_resolution_for_document(
                &device.id,
                &ResolvedHandshakeDocument::Device(device.clone())
            )
            .sn_nat_direct_ipv4
            .is_none()
    );
    for sn in [None, Some("  ".into())] {
        zone.sn = sn;
        assert!(!filtered(&inner, &zone));
    }
    zone.sn = Some("sn.example".into());
    for net_id in [
        None,
        Some("wan"),
        Some("wan_dyn"),
        Some("portmap"),
        Some("lan"),
    ] {
        zone.devices.get_mut("ood1").unwrap().net_id = net_id.map(str::to_owned);
        assert!(!filtered(&inner, &zone), "{net_id:?}");
    }
}

#[tokio::test]
async fn sn_nat_keeps_only_resolved_direct_candidates_on_reconnect() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let target = DID::new("rtcpnatmixed", "mixed.example");
    let (mut gateway, _) = test_device_config("ood1");
    gateway.net_id = Some("nat".into());
    gateway.ips = vec!["192.0.2.3".parse().unwrap(), "192.0.2.99".parse().unwrap()];
    let mut zone = ZoneDocument::new(
        target.clone(),
        gateway.owner.clone(),
        gateway.get_default_key().unwrap(),
    );
    zone.sn = Some("sn.example".into());
    zone.oods = vec![
        "ood1:192.0.2.2".parse().unwrap(),
        "ood2:192.0.2.7".parse().unwrap(),
    ];
    zone.devices.insert("ood1".into(), gateway);
    zone.extra_info
        .insert("gateway_ips".into(), serde_json::json!(["192.0.2.4"]));
    let name = target.to_string();
    let addresses = [
        "192.0.2.1",
        "192.0.2.2",
        "192.0.2.3",
        "192.0.2.4",
        "192.0.2.7",
        "2001:db8::5",
        "::ffff:192.0.2.1",
        "64:ff9b::c000:201",
        "::1",
        "::",
        "fe80::1",
        "fd00::1",
        "ff02::1",
    ]
    .map(|s| s.parse::<IpAddr>().unwrap());
    add_nameinfo_cache(&name, NameInfo::from_address_vec(&name, addresses.to_vec()))
        .await
        .unwrap();
    let mut inner = RTcpInner::new(
        DID::new("dev", "local"),
        "127.0.0.1:0".into(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.this_zone_did = Some(DID::new("web", "local.example"));
    let (mut tunnel, _peer) = test_tunnel(124);
    tunnel.address_resolution = inner.address_resolution_for_document(
        &target,
        &ResolvedHandshakeDocument::Zone(zone.clone()),
    );
    let candidates = tunnel
        .collect_fallback_candidates(SocketAddr::new(addresses[1], DEFAULT_RTCP_STACK_PORT))
        .await;
    let mut ips = candidates.iter().map(SocketAddr::ip).collect::<Vec<_>>();
    ips.sort();
    assert_eq!(ips, vec![addresses[2], addresses[3], addresses[5]]);

    zone.devices.get_mut("ood1").unwrap().net_id = Some("wan_dyn".into());
    add_nameinfo_cache(&name, NameInfo::from_address(&name, addresses[0]))
        .await
        .unwrap();
    let direct =
        inner.address_resolution_for_document(&target, &ResolvedHandshakeDocument::Zone(zone));
    assert_eq!(direct.resolve_ips().await.unwrap(), vec![addresses[0]]);
}

#[test]
fn cross_zone_scope_is_preserved_for_initial_and_reconnect_resolution() {
    let remote_did = DID::from_str("did:web:sn.cross-zone.test").unwrap();
    let initial_context = RtcpAddressResolutionContext::without_device_info(
        remote_did.clone(),
        ResolveIpTargetKind::Zone,
        ResolveIpZoneRelation::CrossZone,
    );
    assert_device_info_disabled(
        &initial_context,
        ResolveIpTargetKind::Zone,
        ResolveIpZoneRelation::CrossZone,
    );

    let (bearing, _peer) = tokio::io::duplex(64 * 1024);
    let encrypted_stream = EncryptedStream::new(
        Box::new(bearing) as RTcpBearingStream,
        &[41; 32],
        &[42; 16],
        EncryptionRole::Initiator,
    );
    let remote_stack = RTcpTargetStackEP {
        did: remote_did,
        stack_port: DEFAULT_RTCP_STACK_PORT,
        explicit_port: true,
        bootstrap_stream_url: None,
    };
    let tunnel = RTcpTunnel::new(
        RTcpStreamBuildHelper::new(),
        DID::new("dev", "scope-reuse-local"),
        &remote_stack,
        initial_context.clone(),
        true,
        encrypted_stream,
        Some(SocketAddr::from(([127, 0, 0, 1], DEFAULT_RTCP_STACK_PORT))),
        None,
        [41; 32],
        &RtcpSecurityConfig::default(),
        Arc::new(MockRTcpListener::new()),
        std::sync::Weak::new(),
    );

    assert_eq!(tunnel.address_resolution, initial_context);
    assert_device_info_disabled(
        &tunnel.address_resolution,
        ResolveIpTargetKind::Zone,
        ResolveIpZoneRelation::CrossZone,
    );
}

// The canonical DEV DID follows the content hash: rotating to a new
// revision hash models a key rotation, while cloning the same identity
// keeps the same canonical device, matching how production derives the
// canonical DID from the verified document's default key.
fn verified_test_identity(logical_did: &str, iat: u64, hash: &str) -> VerifiedTunnelIdentity {
    verified_test_identity_bound(logical_did, iat, hash, &format!("did:dev:{}", hash))
}

fn verified_test_identity_bound(
    logical_did: &str,
    iat: u64,
    hash: &str,
    canonical_dev_did: &str,
) -> VerifiedTunnelIdentity {
    VerifiedTunnelIdentity {
        logical_did: logical_did.to_string(),
        canonical_dev_did: canonical_dev_did.to_string(),
        document_revision: DocRevision {
            iat,
            hash: hash.to_string(),
        },
    }
}

fn test_report(validity: Validity, is_best: bool) -> VerifyResult {
    let mut report = VerifyResult::new(0);
    report.validity = validity;
    report.doc_type = Some(DidDocType::Device);
    report.revision = Some(DocRevision::new(7, "doc"));
    report.is_best = is_best;
    report
}

#[test]
fn freshness_rejection_follows_verify_result() {
    // valid + best: admitted.  Unknown (no material) is not a freshness
    // decision: the caller falls back to the unavailable branch.
    assert!(RTcpInner::freshness_rejection(&test_report(Validity::Valid, true)).is_none());
    assert!(RTcpInner::freshness_rejection(&test_report(Validity::Unknown, false)).is_none());
    assert!(!RTcpInner::is_definite_verify_rejection(&test_report(Validity::Unknown, false)));

    // valid but older than the accepted best: anti-rollback rejection.
    let older = RTcpInner::freshness_rejection(&test_report(Validity::Valid, false))
        .expect("older valid document must be rejected");
    assert!(older.contains("older"));

    // same-iat different-content conflict is reported even when verify
    // already marked the report invalid.
    let mut conflict = test_report(Validity::Invalid, false);
    conflict.conflict = Some(DocRevision::new(7, "other"));
    let reason = RTcpInner::freshness_rejection(&conflict).expect("conflict must be rejected");
    assert!(reason.contains("conflicts with"));
    assert!(RTcpInner::is_definite_verify_rejection(&conflict));
}

#[test]
fn stream_kdf_separates_id_purpose_and_rejects_noncanonical_ids() {
    let (tunnel, _peer) = test_tunnel(91);
    let id_a = "00112233445566778899aabbccddeeff";
    let id_b = "10112233445566778899aabbccddeeff";
    let stream_a = tunnel
        .derive_stream_secrets(id_a, StreamPurpose::Stream)
        .unwrap();
    assert_eq!(
        stream_a,
        tunnel
            .derive_stream_secrets(id_a, StreamPurpose::Stream)
            .unwrap()
    );
    assert_ne!(
        stream_a,
        tunnel
            .derive_stream_secrets(id_b, StreamPurpose::Stream)
            .unwrap()
    );
    assert_ne!(
        stream_a,
        tunnel
            .derive_stream_secrets(id_a, StreamPurpose::Datagram)
            .unwrap()
    );
    for invalid in ["", "abcd", "00112233445566778899aabbccddeefg"] {
        assert!(
            tunnel
                .derive_stream_secrets(invalid, StreamPurpose::Stream)
                .is_err()
        );
    }
}

#[tokio::test]
async fn inbound_stream_ids_are_unique_and_share_one_build_quota() {
    let (bearing, peer) = tokio::io::duplex(64 * 1024);
    let bearing: RTcpBearingStream = Box::new(bearing);
    let encrypted_stream =
        EncryptedStream::new_control(bearing, &[92; 32], &[93; 16], EncryptionRole::Initiator);
    let remote_stack = RTcpTargetStackEP {
        did: DID::new("dev", "rtcp-quota-peer"),
        stack_port: DEFAULT_RTCP_STACK_PORT,
        explicit_port: true,
        bootstrap_stream_url: None,
    };
    let mut limits = RtcpLimitsConfig::default();
    limits.max_pending_stream_builds_per_tunnel = 1;
    let tunnel = RTcpTunnel::new(
        RTcpStreamBuildHelper::new(),
        DID::new("dev", "rtcp-quota-local"),
        &remote_stack,
        RtcpAddressResolutionContext::without_device_info(
            remote_stack.did.clone(),
            ResolveIpTargetKind::Unknown,
            ResolveIpZoneRelation::Unknown,
        ),
        false,
        encrypted_stream,
        None,
        None,
        [92; 32],
        &security_with_limits(&limits),
        Arc::new(MockRTcpListener::new()),
        std::sync::Weak::new(),
    );
    let first_id = "00112233445566778899aabbccddeeff";
    let second_id = "10112233445566778899aabbccddeeff";
    let permit = tunnel.admit_inbound_stream_build(first_id).await.unwrap();
    assert_eq!(
        tunnel
            .admit_inbound_stream_build(first_id)
            .await
            .unwrap_err(),
        OPEN_RESULT_DUPLICATE_STREAM_ID
    );
    assert_eq!(
        tunnel
            .admit_inbound_stream_build(second_id)
            .await
            .unwrap_err(),
        OPEN_RESULT_QUOTA
    );
    drop(permit);
    drop(peer);
}

#[tokio::test]
async fn inbound_stream_id_history_stops_at_configured_epoch_limit() {
    let mut limits = RtcpLimitsConfig::default();
    limits.max_stream_ids_per_tunnel = 3;
    limits.stream_requests_per_second = 100_000;
    limits.stream_request_burst = 1024;
    let (tunnel, _peer) = test_tunnel_with_limits(93, &limits);
    let accepted = [
        "00112233445566778899aabbccddeeff",
        "10112233445566778899aabbccddeeff",
        "20112233445566778899aabbccddeeff",
    ];

    for stream_id in accepted {
        let permit = tunnel.admit_inbound_stream_build(stream_id).await.unwrap();
        drop(permit);
    }
    assert_eq!(tunnel.used_stream_ids.lock().await.len(), 3);

    // Canonical byte storage rejects an uppercase replay even at the cap.
    assert_eq!(
        tunnel
            .admit_inbound_stream_build("00112233445566778899AABBCCDDEEFF")
            .await
            .unwrap_err(),
        OPEN_RESULT_DUPLICATE_STREAM_ID
    );

    for value in 10u128..138 {
        let stream_id = format!("{value:032x}");
        assert_eq!(
            tunnel
                .admit_inbound_stream_build(&stream_id)
                .await
                .unwrap_err(),
            OPEN_RESULT_KEY_EPOCH_EXHAUSTED
        );
    }
    assert_eq!(tunnel.used_stream_ids.lock().await.len(), 3);
}

#[tokio::test]
async fn unused_outbound_reservations_consume_limit_and_close_releases_history() {
    let mut limits = RtcpLimitsConfig::default();
    limits.max_stream_ids_per_tunnel = 2;
    let (tunnel, _peer) = test_tunnel_with_limits(94, &limits);
    let retained_clone = tunnel.clone();

    // Reserving IDs is enough to consume the budget even though no stream
    // leg is built; failed connection attempts must never make an ID
    // reusable within this key epoch.
    tunnel.reserve_outbound_stream_id().await.unwrap();
    tunnel.reserve_outbound_stream_id().await.unwrap();
    assert_eq!(tunnel.used_stream_ids.lock().await.len(), 2);

    let error = tunnel.reserve_outbound_stream_id().await.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
    assert!(tunnel.is_closed());
    assert!(retained_clone.used_stream_ids.lock().await.is_empty());
}

#[tokio::test]
async fn stream_id_can_be_reused_only_after_tunnel_key_epoch_closes() {
    let mut limits = RtcpLimitsConfig::default();
    limits.max_stream_ids_per_tunnel = 1;
    let stream_id = "00112233445566778899aabbccddeeff";
    let (old_tunnel, _old_peer) = test_tunnel_with_limits(95, &limits);

    let permit = old_tunnel
        .admit_inbound_stream_build(stream_id)
        .await
        .unwrap();
    drop(permit);
    assert_eq!(
        old_tunnel
            .admit_inbound_stream_build(stream_id)
            .await
            .unwrap_err(),
        OPEN_RESULT_DUPLICATE_STREAM_ID
    );
    old_tunnel.close().await;
    assert!(old_tunnel.used_stream_ids.lock().await.is_empty());

    let (new_tunnel, _new_peer) = test_tunnel_with_limits(96, &limits);
    let permit = new_tunnel
        .admit_inbound_stream_build(stream_id)
        .await
        .unwrap();
    drop(permit);
}

#[tokio::test]
async fn inbound_epoch_exhaustion_is_reported_before_tunnel_closes() {
    let mut limits = RtcpLimitsConfig::default();
    limits.max_stream_ids_per_tunnel = 1;
    let (bearing, peer) = tokio::io::duplex(64 * 1024);
    let encrypted_stream = EncryptedStream::new_control(
        Box::new(bearing) as RTcpBearingStream,
        &[97; 32],
        &[98; 16],
        EncryptionRole::Initiator,
    );
    let mut encrypted_peer =
        EncryptedStream::new_control(peer, &[97; 32], &[98; 16], EncryptionRole::Responder);
    let remote_stack = RTcpTargetStackEP {
        did: DID::new("dev", "rtcp-exhaustion-peer"),
        stack_port: DEFAULT_RTCP_STACK_PORT,
        explicit_port: true,
        bootstrap_stream_url: None,
    };
    let tunnel = RTcpTunnel::new(
        RTcpStreamBuildHelper::new(),
        DID::new("dev", "rtcp-exhaustion-local"),
        &remote_stack,
        RtcpAddressResolutionContext::without_device_info(
            remote_stack.did.clone(),
            ResolveIpTargetKind::Unknown,
            ResolveIpZoneRelation::Unknown,
        ),
        false,
        encrypted_stream,
        None,
        None,
        [97; 32],
        &security_with_limits(&limits),
        Arc::new(MockRTcpListener::new()),
        std::sync::Weak::new(),
    );

    let permit = tunnel
        .admit_inbound_stream_build("00112233445566778899aabbccddeeff")
        .await
        .unwrap();
    drop(permit);
    tunnel
        .process_package(RTcpTunnelPackage::Open(RTcpOpenPackage::new(
            42,
            "10112233445566778899aabbccddeeff".to_string(),
            Some(StreamPurpose::Stream),
            443,
            Some("service.example".to_string()),
        )))
        .await
        .unwrap();

    let response = timeout(
        Duration::from_secs(1),
        RTcpTunnelPackage::read_package(Pin::new(&mut encrypted_peer), false, "test-peer"),
    )
    .await
    .unwrap()
    .unwrap();
    match response {
        RTcpTunnelPackage::OpenResp(response) => {
            assert_eq!(response.seq, 42);
            assert_eq!(response.body.result, OPEN_RESULT_KEY_EPOCH_EXHAUSTED);
        }
        other => panic!("unexpected exhaustion response: {:?}", other),
    }
    assert!(tunnel.is_closed());
    assert!(tunnel.used_stream_ids.lock().await.is_empty());
}

#[tokio::test]
async fn peer_epoch_exhaustion_result_closes_local_tunnel_after_waking_waiter() {
    let (tunnel, _peer) = test_tunnel(99);
    tunnel.used_stream_ids.lock().await.insert([1; 16]);
    let (sender, receiver) = oneshot::channel();
    tunnel.open_resp_waiters.lock().await.insert(7, sender);

    tunnel
        .process_package(RTcpTunnelPackage::OpenResp(RTcpOpenRespPackage::new(
            7,
            OPEN_RESULT_KEY_EPOCH_EXHAUSTED,
        )))
        .await
        .unwrap();

    assert_eq!(receiver.await.unwrap(), OPEN_RESULT_KEY_EPOCH_EXHAUSTED);
    assert!(tunnel.is_closed());
    assert!(tunnel.used_stream_ids.lock().await.is_empty());
}

#[test]
fn stream_id_epoch_limit_has_a_non_configurable_hard_ceiling() {
    let mut security = RtcpSecurityConfig::default();
    security.limits.max_stream_ids_per_tunnel = MAX_STREAM_IDS_PER_TUNNEL_HARD_LIMIT + 1;
    assert!(security.validate().is_err());
}

#[tokio::test]
async fn shutdown_closes_all_tunnels_aborts_tasks_and_rejects_late_registration() {
    struct TaskDropFlag(Arc<AtomicBool>);

    impl Drop for TaskDropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let rtcp = RTcp::new(
        DID::new("dev", "shutdown-test-local"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let key = "shutdown-test-key";
    let (existing, _existing_peer) = test_tunnel_with_runtime_tasks(
        101,
        &RtcpLimitsConfig::default(),
        Arc::downgrade(&rtcp.runtime_tasks),
    );
    assert!(
        rtcp.inner
            .tunnel_map
            .register_outbound_if_absent(key, existing.clone(), None)
            .await
            .is_ok()
    );

    let task_dropped = Arc::new(AtomicBool::new(false));
    let (task_started_tx, task_started_rx) = oneshot::channel();
    assert!(existing.spawn_runtime_task({
        let task_dropped = task_dropped.clone();
        async move {
            let _drop_flag = TaskDropFlag(task_dropped);
            let _ = task_started_tx.send(());
            std::future::pending::<()>().await;
        }
    }));
    task_started_rx.await.unwrap();

    rtcp.shutdown().await;

    assert!(existing.is_closed());
    assert_eq!(rtcp.inner.tunnel_map.primary_len().await, 0);
    assert!(task_dropped.load(Ordering::SeqCst));
    assert!(!existing.spawn_runtime_task(async {}));
    assert!(matches!(
        rtcp.create_tunnel(Some("late-target")).await,
        Err(TunnelError::InvalidState(reason)) if reason == RTCP_STOPPED_REASON
    ));

    let (late_inbound, _late_inbound_peer) = test_tunnel(102);
    let inbound_registration = rtcp
        .inner
        .tunnel_map
        .replace_authenticated_inbound(key, late_inbound.clone(), None)
        .await;
    assert!(!inbound_registration.accepted);
    assert_eq!(
        inbound_registration.rejection_reason.as_deref(),
        Some(RTCP_STOPPED_REASON)
    );
    assert!(!RTcpTunnelMap::finish_authenticated_registration(inbound_registration).await);
    assert!(late_inbound.is_closed());

    let (late_outbound, _late_outbound_peer) = test_tunnel(103);
    assert!(matches!(
        rtcp.inner
            .tunnel_map
            .register_outbound_if_absent(key, late_outbound.clone(), None)
            .await,
        Err(OutboundRegisterError::Stopped)
    ));
    assert!(late_outbound.is_closed());
    assert_eq!(rtcp.inner.tunnel_map.primary_len().await, 0);
}

#[tokio::test]
async fn shutdown_drains_inbound_cleanup_from_aborted_runtime_task() {
    let rtcp = Arc::new(RTcp::new(
        DID::new("dev", "shutdown-cleanup-test-local"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    ));
    let (accepted, _accepted_peer) = test_tunnel(104);
    let (replaced, mut replaced_peer) = test_tunnel(105);
    let replaced_write_guard = replaced.write_stream.lock().await;
    let replaced_for_cleanup = replaced.clone();
    let (waiter_tx, waiter_rx) = oneshot::channel();
    replaced.open_resp_waiters.lock().await.insert(1, waiter_tx);
    replaced.mark_closed();

    let task_owner = rtcp.inner.clone();
    assert!(rtcp.runtime_tasks.spawn(async move {
        task_owner
            .run_established_inbound(EstablishedInboundTunnel {
                tunnel: accepted,
                tunnel_key: "shutdown-cleanup-test-key".to_string(),
                source_device_id: "did:dev:shutdown-cleanup-test-peer".to_string(),
                source_addr: "127.0.0.1:12345".parse().unwrap(),
                registration: InboundTunnelRegistration {
                    accepted: true,
                    rejection_reason: None,
                    replaced: Some(replaced_for_cleanup),
                    superseded: Vec::new(),
                    rejected: None,
                },
                authority_confirmation: None,
            })
            .await;
    }));

    timeout(Duration::from_secs(1), waiter_rx)
        .await
        .expect("replacement cleanup did not start")
        .expect_err("replaced tunnel waiter should be closed");

    let shutdown_owner = rtcp.clone();
    let shutdown = task::spawn(async move {
        shutdown_owner.shutdown().await;
    });
    tokio::task::yield_now().await;
    assert!(
        !shutdown.is_finished(),
        "shutdown must drain, not abort, the blocked cleanup"
    );

    drop(replaced_write_guard);
    timeout(Duration::from_secs(1), shutdown)
        .await
        .expect("shutdown did not finish after cleanup was unblocked")
        .unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), replaced_peer.read(&mut byte))
            .await
            .expect("replaced tunnel transport was not shut down")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn shutdown_drains_publication_guard_cleanup_dropped_by_abort() {
    let rtcp = Arc::new(RTcp::new(
        DID::new("dev", "shutdown-guard-test-local"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    ));
    let key = "shutdown-guard-test-key";
    let (published, _published_peer) = test_tunnel(106);
    let registration = rtcp
        .inner
        .tunnel_map
        .replace_authenticated_inbound(key, published.clone(), None)
        .await;
    assert!(registration.accepted);

    let (replaced, mut replaced_peer) = test_tunnel(107);
    let replaced_write_guard = replaced.write_stream.lock().await;
    let replaced_for_cleanup = replaced.clone();
    let (waiter_tx, waiter_rx) = oneshot::channel();
    replaced.open_resp_waiters.lock().await.insert(1, waiter_tx);
    replaced.mark_closed();
    let registration = InboundTunnelRegistration {
        replaced: Some(replaced_for_cleanup),
        ..registration
    };

    let (guard_ready_tx, guard_ready_rx) = oneshot::channel();
    let guard = PublishedInboundGuard::new(
        rtcp.inner.tunnel_map.clone(),
        rtcp.cleanup_tasks.clone(),
        key.to_string(),
        published,
        registration,
    );
    assert!(rtcp.runtime_tasks.spawn(async move {
        let _guard = guard;
        let _ = guard_ready_tx.send(());
        std::future::pending::<()>().await;
    }));
    guard_ready_rx.await.unwrap();

    let shutdown_owner = rtcp.clone();
    let shutdown = task::spawn(async move {
        shutdown_owner.shutdown().await;
    });
    timeout(Duration::from_secs(1), waiter_rx)
        .await
        .expect("publication guard cleanup did not run after parent abort")
        .expect_err("replaced tunnel waiter should be closed");
    assert!(
        !shutdown.is_finished(),
        "shutdown must wait for publication guard cleanup"
    );

    drop(replaced_write_guard);
    timeout(Duration::from_secs(1), shutdown)
        .await
        .expect("shutdown did not finish after guard cleanup was unblocked")
        .unwrap();
    let mut byte = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(1), replaced_peer.read(&mut byte))
            .await
            .expect("guard cleanup did not shut down replaced transport")
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn detached_tunnel_close_is_concurrent_and_timeout_bounded() {
    let (blocked, _blocked_peer) = test_tunnel(104);
    let (closable, _closable_peer) = test_tunnel(105);
    let blocked_write_guard = blocked.write_stream.lock().await;
    let (waiter_tx, waiter_rx) = oneshot::channel();
    closable.open_resp_waiters.lock().await.insert(1, waiter_tx);

    let closed = timeout(
        Duration::from_secs(1),
        RTcpTunnelMap::close_detached_with_timeout(
            vec![blocked.clone(), closable.clone()],
            "test shutdown",
            Duration::from_millis(100),
        ),
    )
    .await
    .expect("detached tunnel close exceeded its timeout");

    assert_eq!(closed, 2);
    assert!(blocked.is_closed());
    assert!(closable.is_closed());
    timeout(Duration::from_secs(1), waiter_rx)
        .await
        .expect("unblocked tunnel was not closed concurrently")
        .expect_err("closing the unblocked tunnel should drop its waiter");

    drop(blocked_write_guard);
    timeout(Duration::from_secs(1), blocked.close())
        .await
        .expect("blocked tunnel cleanup did not finish after releasing its write lock");
}

#[tokio::test]
async fn inbound_tunnel_registration_keeps_first_live_instance() {
    let map = RTcpTunnelMap::new();
    let key = "local_remote";
    let (old_tunnel, _old_peer) = test_tunnel(1);
    let (new_tunnel, _new_peer) = test_tunnel(2);

    let first = map
        .replace_authenticated_inbound(key, old_tunnel.clone(), None)
        .await;
    assert!(first.accepted);
    assert!(first.replaced.is_none());
    assert!(
        map.get_tunnel(key)
            .await
            .unwrap()
            .is_same_instance(&old_tunnel)
    );

    let duplicate = map
        .replace_authenticated_inbound(key, new_tunnel.clone(), None)
        .await;
    assert!(!duplicate.accepted);
    assert!(duplicate.replaced.is_none());
    assert!(duplicate.rejection_reason.is_some());
    assert!(RTcpTunnelMap::finish_authenticated_registration(duplicate).await == false);
    assert!(new_tunnel.is_closed());
    assert!(!old_tunnel.is_closed());
    assert!(
        map.get_tunnel(key)
            .await
            .unwrap()
            .is_same_instance(&old_tunnel)
    );

    assert!(!map.remove_if_current(key, &new_tunnel).await);
    assert!(map.remove_if_current(key, &old_tunnel).await);
    assert!(map.get_tunnel(key).await.is_none());
}

#[tokio::test]
async fn concurrent_authenticated_inbound_registrations_keep_first_instance() {
    const TUNNEL_COUNT: usize = 8;

    let map = RTcpTunnelMap::new();
    let key = "local_concurrent-remote";
    let barrier = Arc::new(tokio::sync::Barrier::new(TUNNEL_COUNT));
    let mut tunnels = Vec::new();
    let mut peers = Vec::new();
    let mut tasks = Vec::new();

    for index in 0..TUNNEL_COUNT {
        let (tunnel, peer) = test_tunnel(index as u8 + 10);
        tunnels.push(tunnel.clone());
        peers.push(peer);
        let map = map.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            tokio::time::sleep(Duration::from_millis(index as u64 * 5)).await;
            let registration = map.replace_authenticated_inbound(key, tunnel, None).await;
            RTcpTunnelMap::finish_authenticated_registration(registration).await
        }));
    }

    let mut accepted = 0;
    for task in tasks {
        accepted += usize::from(task.await.unwrap());
    }

    let current = map.get_tunnel(key).await.unwrap();
    assert_eq!(accepted, 1);
    assert!(current.is_same_instance(tunnels.first().unwrap()));
    assert_eq!(map.primary_len().await, 1);
    assert!(!tunnels.first().unwrap().is_closed());
    for tunnel in &tunnels[1..] {
        assert!(tunnel.is_closed());
    }
}

#[tokio::test]
async fn newer_verified_revision_closes_old_key_and_old_cleanup_is_safe() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:rotation.example";
    let old_key = "local_did:dev:old-key";
    let new_key = "local_did:dev:new-key";
    let (old_tunnel, _old_peer) = test_tunnel(40);
    let (new_tunnel, _new_peer) = test_tunnel(41);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            old_key,
            old_tunnel.clone(),
            Some((
                verified_test_identity(logical_did, 1, "rev-1"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            new_key,
            new_tunnel.clone(),
            Some((
                verified_test_identity(logical_did, 2, "rev-2"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );

    assert!(old_tunnel.is_closed());
    assert!(!new_tunnel.is_closed());
    assert!(map.get_tunnel(old_key).await.is_none());
    assert!(
        map.get_tunnel(new_key)
            .await
            .unwrap()
            .is_same_instance(&new_tunnel)
    );
    assert!(!map.is_verified_instance_indexed(&old_tunnel).await);
    assert!(map.is_verified_instance_indexed(&new_tunnel).await);
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
    // The higher revision moved the name's binding to the new canonical
    // dev in the same commit sequence; the old canonical key is released.
    assert_eq!(map.bound_logical_for_dev("did:dev:rev-1").await, None);
    assert_eq!(
        map.bound_logical_for_dev("did:dev:rev-2").await,
        Some(logical_did.to_string())
    );

    assert!(
        !map.remove_if_current(old_key, &old_tunnel).await,
        "the old revision's delayed run-loop cleanup must not affect the new key"
    );
    assert!(
        map.get_tunnel(new_key)
            .await
            .unwrap()
            .is_same_instance(&new_tunnel)
    );
}

#[tokio::test]
async fn older_revision_losing_cache_race_closes_itself_without_indexing() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:race.example";
    let new_key = "local_did:dev:race-new";
    let old_key = "local_did:dev:race-old";
    let (new_tunnel, _new_peer) = test_tunnel(42);
    let (late_old_tunnel, _old_peer) = test_tunnel(43);

    // B commits and scans first.  A reaches the cache serialization
    // point later, receives IgnoredOlder, and must self-close instead of
    // entering the index.  This is the opposite ordering from the
    // rotation test above and closes the other half of the race.
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            new_key,
            new_tunnel.clone(),
            Some((
                verified_test_identity(logical_did, 2, "rev-2"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            old_key,
            late_old_tunnel.clone(),
            Some((
                verified_test_identity(logical_did, 1, "rev-1"),
                VerifiedCommitOutcome::Rejected,
            )),
        )
        .await
    );

    assert!(late_old_tunnel.is_closed());
    assert!(!new_tunnel.is_closed());
    assert!(map.get_tunnel(old_key).await.is_none());
    assert!(!map.is_verified_instance_indexed(&late_old_tunnel).await);
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
}

#[tokio::test]
async fn key_only_tunnel_is_not_indexed_or_kicked_by_named_revision() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:unverified-claim.example";
    let key_only_key = "local_did:dev:key-only";
    let named_key = "local_did:dev:verified";
    let (key_only_tunnel, _key_only_peer) = test_tunnel(44);
    let (named_tunnel, _named_peer) = test_tunnel(45);
    let (verified_key_did_tunnel, _verified_key_did_peer) = test_tunnel(54);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            key_only_key,
            key_only_tunnel.clone(),
            None
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:verified-key-did",
            verified_key_did_tunnel.clone(),
            Some((
                verified_test_identity("did:dev:verified-key-only", 2, "key-revision"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            named_key,
            named_tunnel.clone(),
            Some((
                verified_test_identity(logical_did, 2, "rev-2"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );

    assert!(!key_only_tunnel.is_closed());
    assert!(!map.is_verified_instance_indexed(&key_only_tunnel).await);
    assert!(
        !map.is_verified_instance_indexed(&verified_key_did_tunnel)
            .await
    );
    assert!(map.is_verified_instance_indexed(&named_tunnel).await);
    assert_eq!(map.primary_len().await, 3);
}

#[tokio::test]
async fn same_revision_keeps_live_slot_without_cross_key_kick() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:same-revision.example";
    let same_key = "local_did:dev:same-key";
    let other_key = "local_did:dev:unexpected-other-key";
    let identity = verified_test_identity(logical_did, 7, "same-document");
    let (first, _first_peer) = test_tunnel(46);
    let (same_slot_new, _same_slot_peer) = test_tunnel(47);
    let (other_slot, _other_slot_peer) = test_tunnel(48);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            same_key,
            first.clone(),
            Some((identity.clone(), VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            same_key,
            same_slot_new.clone(),
            Some((identity.clone(), VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(!first.is_closed());
    assert!(same_slot_new.is_closed());
    assert_eq!(map.verified_identity_len(logical_did).await, 1);

    // A single document normally implies one canonical device key. If the
    // impossible-looking cross-key state is observed, log it but do not
    // invent an ordering or close either same-revision tunnel.
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            other_key,
            other_slot.clone(),
            Some((identity, VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(!first.is_closed());
    assert!(!other_slot.is_closed());
    assert_eq!(map.verified_identity_len(logical_did).await, 2);
}

#[tokio::test]
async fn verified_index_cleanup_tracks_normal_and_abnormal_exit() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:cleanup.example";
    let first_key = "local_did:dev:cleanup-1";
    let second_key = "local_did:dev:cleanup-2";
    let identity = verified_test_identity(logical_did, 9, "same-document");
    let (normal, _normal_peer) = test_tunnel(49);
    let (abnormal, _abnormal_peer) = test_tunnel(50);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            first_key,
            normal.clone(),
            Some((identity.clone(), VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            second_key,
            abnormal.clone(),
            Some((identity, VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert_eq!(map.verified_identity_len(logical_did).await, 2);

    assert!(map.remove_if_current(first_key, &normal).await);
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
    abnormal.mark_closed();
    assert!(map.remove_if_current(second_key, &abnormal).await);
    assert_eq!(map.verified_identity_len(logical_did).await, 0);
    assert_eq!(map.primary_len().await, 0);
}

#[tokio::test]
async fn authority_negative_closes_all_verified_instances_only() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:authority-negative.example";
    let identity = verified_test_identity(logical_did, 11, "same-document");
    let (first, _first_peer) = test_tunnel(51);
    let (second, _second_peer) = test_tunnel(52);
    let (key_only, _key_only_peer) = test_tunnel(53);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-1",
            first.clone(),
            Some((identity.clone(), VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-2",
            second.clone(),
            Some((identity, VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-key-only",
            key_only.clone(),
            None,
        )
        .await
    );

    assert_eq!(
        map.close_verified_identity(logical_did, "AuthorityNotCurrent")
            .await,
        2
    );
    assert!(first.is_closed());
    assert!(second.is_closed());
    assert!(!key_only.is_closed());
    assert_eq!(map.verified_identity_len(logical_did).await, 0);
    assert_eq!(map.binding_len().await, 0);
    assert_eq!(map.primary_len().await, 1);
}

#[tokio::test]
async fn authority_negative_rejects_reconnect_without_publication() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:authority-reconnect.example";
    let revision = DocRevision {
        iat: 12,
        hash: "rejected-document".to_string(),
    };
    let identity = verified_test_identity_bound(
        logical_did,
        revision.iat,
        &revision.hash,
        "did:dev:authority-reconnect",
    );
    let (initial, _initial_peer) = test_tunnel(54);
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-reconnect",
            initial.clone(),
            Some((identity.clone(), VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
    assert_eq!(
        map.force_authority_negative(
            logical_did,
            Some(revision.clone()),
            "AuthorityNotCurrent(Superseded)",
        )
        .await,
        1
    );
    assert!(initial.is_closed());

    let (candidate, _peer) = test_tunnel(56);
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-reconnect",
            candidate.clone(),
            Some((identity, VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(candidate.is_closed());
    assert_eq!(map.primary_len().await, 0);
    assert_eq!(map.verified_identity_len(logical_did).await, 0);
    assert_eq!(map.binding_len().await, 0);
    let negative = map
        .authority_negative_snapshot(logical_did)
        .await
        .expect("Negative must remain active after rejected reconnect");
    assert_eq!(negative.rejected_revision, Some(revision));
}

#[tokio::test]
async fn authority_negative_wins_race_with_inbound_commit() {
    for round in 0..32u8 {
        let map = RTcpTunnelMap::new();
        let logical_did = format!("did:web:authority-race-{}.example", round);
        let canonical_dev_did = format!("did:dev:authority-race-{}", round);
        let tunnel_key = format!("local_{}", canonical_dev_did);
        let revision = DocRevision {
            iat: u64::from(round) + 20,
            hash: format!("race-document-{}", round),
        };
        let identity = verified_test_identity_bound(
            &logical_did,
            revision.iat,
            &revision.hash,
            &canonical_dev_did,
        );
        let (candidate, peer) = test_tunnel(100u8.wrapping_add(round));
        let barrier = Arc::new(tokio::sync::Barrier::new(3));

        let commit_map = map.clone();
        let commit_barrier = barrier.clone();
        let commit_tunnel = candidate.clone();
        let commit_key = tunnel_key.clone();
        let commit = tokio::spawn(async move {
            commit_barrier.wait().await;
            commit_map
                .complete_authenticated_inbound_with_outcome(
                    &commit_key,
                    commit_tunnel,
                    Some((identity, VerifiedCommitOutcome::Accepted)),
                )
                .await
        });

        let negative_map = map.clone();
        let negative_barrier = barrier.clone();
        let negative_did = logical_did.clone();
        let negative_revision = revision.clone();
        let negative = tokio::spawn(async move {
            negative_barrier.wait().await;
            negative_map
                .force_authority_negative(
                    &negative_did,
                    Some(negative_revision),
                    "concurrent authority rejection",
                )
                .await
        });

        barrier.wait().await;
        let _accepted_before_negative = commit.await.unwrap();
        let _closed_by_negative = negative.await.unwrap();
        assert!(candidate.is_closed(), "round {} left candidate open", round);
        assert_eq!(map.primary_len().await, 0, "round {}", round);
        assert_eq!(
            map.verified_identity_len(&logical_did).await,
            0,
            "round {}",
            round
        );
        assert_eq!(map.binding_len().await, 0, "round {}", round);
        drop(peer);
    }
}

#[tokio::test]
async fn authority_negative_clears_only_for_matching_current_generation() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:authority-recovery.example";
    let rejected = DocRevision {
        iat: 30,
        hash: "rejected".to_string(),
    };
    let current = DocRevision {
        iat: 31,
        hash: "current".to_string(),
    };
    map.force_authority_negative(
        logical_did,
        Some(rejected),
        "AuthorityNotCurrent(DifferentDocument)",
    )
    .await;
    let negative = map.authority_negative_snapshot(logical_did).await.unwrap();

    assert!(
        !map.clear_authority_negative_if_current(
            logical_did,
            negative.generation.wrapping_add(1),
            &current,
            40,
        )
        .await
    );
    assert!(map.authority_negative_snapshot(logical_did).await.is_some());
    assert!(
        map.clear_authority_negative_if_current(
            logical_did,
            negative.generation,
            &current,
            41,
        )
        .await
    );
    assert!(map.authority_negative_snapshot(logical_did).await.is_none());
    assert!(
        map.authority_confirmed_revision(logical_did, &current)
            .await
    );
}

#[tokio::test]
async fn authority_unavailable_does_not_block_snapshot_admission() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:authority-unavailable.example";
    let identity = verified_test_identity(logical_did, 44, "unavailable-document");
    let ticket = map
        .begin_authority_confirmation(logical_did, &identity.document_revision, 50, Some(0))
        .await
        .unwrap();
    map.complete_authority_unavailable_if_current(logical_did, &ticket, 51)
        .await;

    let (candidate, _peer) = test_tunnel(55);
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            "local_did:dev:authority-unavailable",
            candidate.clone(),
            Some((identity, VerifiedCommitOutcome::Accepted)),
        )
        .await
    );
    assert!(!candidate.is_closed());
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
}

#[tokio::test]
async fn inbound_second_logical_name_for_same_canonical_dev_is_rejected() {
    let map = RTcpTunnelMap::new();
    let shared_dev = "did:dev:shared-binding-key";
    let tunnel_key = "local_did:dev:shared-binding-key";
    let (first, _first_peer) = test_tunnel(60);
    let (second, _second_peer) = test_tunnel(61);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            tunnel_key,
            first.clone(),
            Some((
                verified_test_identity_bound("did:web:name-a.example", 5, "doc-a", shared_dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert_eq!(
        map.bound_logical_for_dev(shared_dev).await,
        Some("did:web:name-a.example".to_string())
    );

    // The conflicting name arrives under the SAME canonical tunnel key
    // (it proves possession of the same device key). It must be rejected
    // and must not replace the legitimate binding's tunnel.
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            tunnel_key,
            second.clone(),
            Some((
                verified_test_identity_bound("did:web:name-b.example", 6, "doc-b", shared_dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );

    assert!(second.is_closed());
    assert!(!first.is_closed());
    assert!(
        map.get_tunnel(tunnel_key)
            .await
            .unwrap()
            .is_same_instance(&first)
    );
    assert_eq!(
        map.bound_logical_for_dev(shared_dev).await,
        Some("did:web:name-a.example".to_string())
    );
    assert!(!map.is_verified_instance_indexed(&second).await);
    assert_eq!(map.verified_identity_len("did:web:name-b.example").await, 0);
}

#[tokio::test]
async fn concurrent_conflicting_names_admit_exactly_one_binding() {
    const RACERS: usize = 8;
    let map = RTcpTunnelMap::new();
    let shared_dev = "did:dev:race-binding-key";
    let tunnel_key = "local_did:dev:race-binding-key";
    let barrier = Arc::new(tokio::sync::Barrier::new(RACERS));
    let mut tunnels = Vec::new();
    let mut peers = Vec::new();
    for i in 0..RACERS {
        let (tunnel, peer) = test_tunnel(70 + i as u8);
        tunnels.push(tunnel);
        peers.push(peer);
    }

    let mut handles = Vec::new();
    for (i, tunnel) in tunnels.iter().cloned().enumerate() {
        let map = map.clone();
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            map.complete_authenticated_inbound_with_outcome(
                tunnel_key,
                tunnel,
                Some((
                    verified_test_identity_bound(
                        &format!("did:web:racer-{}.example", i),
                        5,
                        &format!("doc-{}", i),
                        shared_dev,
                    ),
                    VerifiedCommitOutcome::Accepted,
                )),
            )
            .await
        }));
    }
    let mut accepted = 0;
    for handle in handles {
        if handle.await.unwrap() {
            accepted += 1;
        }
    }

    assert_eq!(
        accepted, 1,
        "exactly one logical name may win the canonical dev binding"
    );
    let current = map
        .get_tunnel(tunnel_key)
        .await
        .expect("winner tunnel must stay current");
    assert!(!current.is_closed());
    let mut open = 0;
    for tunnel in &tunnels {
        if !tunnel.is_closed() {
            open += 1;
            assert!(current.is_same_instance(tunnel));
        }
    }
    assert_eq!(open, 1);
    assert_eq!(map.binding_len().await, 1);
    assert!(map.bound_logical_for_dev(shared_dev).await.is_some());
}

#[tokio::test]
async fn same_revision_conflicting_content_is_rejected_fail_closed() {
    let map = RTcpTunnelMap::new();
    let logical_did = "did:web:same-iat-conflict.example";
    let key_a = "local_did:dev:same-iat-a";
    let key_b = "local_did:dev:same-iat-b";
    let (first, _first_peer) = test_tunnel(80);
    let (second, _second_peer) = test_tunnel(81);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            key_a,
            first.clone(),
            Some((
                verified_test_identity(logical_did, 7, "content-a"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );

    // name-client's CAS reports a same-iat different-content write as
    // RejectedConflict: definite rejection, current binding untouched.
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            key_b,
            second.clone(),
            Some((
                verified_test_identity(logical_did, 7, "content-b"),
                VerifiedCommitOutcome::Rejected,
            )),
        )
        .await
    );
    assert!(second.is_closed());
    assert!(!first.is_closed());

    // Defense in depth: even a stored outcome cannot publish a same-iat
    // different-content revision while the current one is live -- the
    // in-map same-version gate keeps the race window fail-closed.
    let (third, _third_peer) = test_tunnel(82);
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            key_b,
            third.clone(),
            Some((
                verified_test_identity(logical_did, 7, "content-c"),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(third.is_closed());
    assert!(!first.is_closed());
    assert_eq!(map.verified_identity_len(logical_did).await, 1);
    assert!(
        map.get_tunnel(key_a)
            .await
            .unwrap()
            .is_same_instance(&first)
    );
}

#[tokio::test]
async fn outbound_binding_arbitrates_reuse_and_cleanup() {
    let map = RTcpTunnelMap::new();
    let dev = "did:dev:outbound-bound-key";
    let key = "local_did:dev:outbound-bound-key";
    let binding_a = OutboundNameBinding {
        logical_did: "did:web:out-a.example".to_string(),
        canonical_dev_did: dev.to_string(),
    };
    let binding_b = OutboundNameBinding {
        logical_did: "did:web:out-b.example".to_string(),
        canonical_dev_did: dev.to_string(),
    };
    let (tunnel, _peer) = test_tunnel(84);

    assert!(
        map.acquire_outbound(key, Some(&binding_a))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        map.register_outbound_if_absent(key, tunnel.clone(), Some(&binding_a))
            .await
            .is_ok()
    );
    assert_eq!(
        map.bound_logical_for_dev(dev).await,
        Some(binding_a.logical_did.clone())
    );

    // Direct did:dev reuse carries no binding and shares the tunnel.
    let reused = map
        .acquire_outbound(key, None)
        .await
        .unwrap()
        .expect("direct dev addressing must reuse the bound tunnel");
    assert!(reused.is_same_instance(&tunnel));

    // The same name reuses; a second name is rejected explicitly.
    assert!(
        map.acquire_outbound(key, Some(&binding_a))
            .await
            .unwrap()
            .unwrap()
            .is_same_instance(&tunnel)
    );
    let err = match map.acquire_outbound(key, Some(&binding_b)).await {
        Err(OutboundAcquireError::BindingConflict(err)) => err,
        Err(other) => panic!("expected a binding conflict, got {other:?}"),
        Ok(_) => panic!("second logical name must not silently reuse the bound tunnel"),
    };
    assert!(
        err.contains("out-a.example"),
        "conflict must name the bound logical: {err}"
    );
    match map
        .register_outbound_if_absent(key, tunnel.clone(), Some(&binding_b))
        .await
    {
        Err(OutboundRegisterError::BindingConflict(err)) => {
            assert!(err.contains("out-a.example"))
        }
        _ => panic!("second logical name registration must report a binding conflict"),
    }

    // run-loop exit cleanup releases both index directions.
    assert!(map.remove_if_current(key, &tunnel).await);
    assert_eq!(map.binding_len().await, 0);
    assert_eq!(map.bound_logical_for_dev(dev).await, None);
}

#[tokio::test]
async fn named_reuse_of_unbound_tunnel_records_binding() {
    let map = RTcpTunnelMap::new();
    let dev = "did:dev:late-bound-key";
    let key = "local_did:dev:late-bound-key";
    let (tunnel, _peer) = test_tunnel(85);
    assert!(
        map.register_outbound_if_absent(key, tunnel.clone(), None)
            .await
            .is_ok()
    );
    assert_eq!(map.binding_len().await, 0);

    // The first named reuse claims the binding...
    let binding_a = OutboundNameBinding {
        logical_did: "did:web:late-a.example".to_string(),
        canonical_dev_did: dev.to_string(),
    };
    assert!(
        map.acquire_outbound(key, Some(&binding_a))
            .await
            .unwrap()
            .unwrap()
            .is_same_instance(&tunnel)
    );
    assert_eq!(
        map.bound_logical_for_dev(dev).await,
        Some(binding_a.logical_did.clone())
    );
    // ...so a second name can no longer share the same device silently.
    let binding_b = OutboundNameBinding {
        logical_did: "did:web:late-b.example".to_string(),
        canonical_dev_did: dev.to_string(),
    };
    assert!(matches!(
        map.acquire_outbound(key, Some(&binding_b)).await,
        Err(OutboundAcquireError::BindingConflict(_))
    ));
}

#[tokio::test]
async fn closed_instances_do_not_defend_a_binding() {
    let map = RTcpTunnelMap::new();
    let shared_dev = "did:dev:stale-binding-key";
    let tunnel_key = "local_did:dev:stale-binding-key";
    let (first, _first_peer) = test_tunnel(86);
    let (second, _second_peer) = test_tunnel(87);

    assert!(
        map.complete_authenticated_inbound_with_outcome(
            tunnel_key,
            first.clone(),
            Some((
                verified_test_identity_bound("did:web:stale-a.example", 3, "doc-a", shared_dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    // The bound instance died (marked closed) but its run-loop cleanup
    // has not run yet. A different name may then claim the canonical
    // dev: the stale binding is pruned instead of blocking it.
    first.mark_closed();
    assert!(
        map.complete_authenticated_inbound_with_outcome(
            tunnel_key,
            second.clone(),
            Some((
                verified_test_identity_bound("did:web:stale-b.example", 4, "doc-b", shared_dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert_eq!(
        map.bound_logical_for_dev(shared_dev).await,
        Some("did:web:stale-b.example".to_string())
    );
    assert!(
        map.get_tunnel(tunnel_key)
            .await
            .unwrap()
            .is_same_instance(&second)
    );
    assert_eq!(map.binding_len().await, 1);
}

#[tokio::test]
async fn outbound_binding_blocks_conflicting_inbound_name() {
    let map = RTcpTunnelMap::new();
    let dev = "did:dev:cross-bound-key";
    let key = "local_did:dev:cross-bound-key";
    let (outbound, _outbound_peer) = test_tunnel(88);
    let binding = OutboundNameBinding {
        logical_did: "did:web:cross-out.example".to_string(),
        canonical_dev_did: dev.to_string(),
    };
    assert!(
        map.register_outbound_if_absent(key, outbound.clone(), Some(&binding))
            .await
            .is_ok()
    );

    let (inbound, _inbound_peer) = test_tunnel(89);
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            key,
            inbound.clone(),
            Some((
                verified_test_identity_bound("did:web:cross-in.example", 9, "doc-in", dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(inbound.is_closed());
    assert!(!outbound.is_closed());
    assert!(
        map.get_tunnel(key)
            .await
            .unwrap()
            .is_same_instance(&outbound)
    );

    // A duplicate inbound connection for the same name is also rejected;
    // the already-published outbound instance remains the shared winner.
    let (inbound_same, _inbound_same_peer) = test_tunnel(90);
    assert!(
        !map.complete_authenticated_inbound_with_outcome(
            key,
            inbound_same.clone(),
            Some((
                verified_test_identity_bound("did:web:cross-out.example", 9, "doc-out", dev),
                VerifiedCommitOutcome::Accepted,
            )),
        )
        .await
    );
    assert!(inbound_same.is_closed());
    assert!(!outbound.is_closed());
    assert!(
        map.get_tunnel(key)
            .await
            .unwrap()
            .is_same_instance(&outbound)
    );
    assert_eq!(
        map.bound_logical_for_dev(dev).await,
        Some("did:web:cross-out.example".to_string())
    );
    assert_eq!(map.binding_len().await, 1);
}

#[tokio::test]
async fn authority_negative_also_closes_outbound_bound_tunnels() {
    let map = RTcpTunnelMap::new();
    let logical = "did:web:authority-outbound.example";
    let dev = "did:dev:authority-outbound-key";
    let key = "local_did:dev:authority-outbound-key";
    let (outbound, _peer) = test_tunnel(93);
    let binding = OutboundNameBinding {
        logical_did: logical.to_string(),
        canonical_dev_did: dev.to_string(),
    };
    assert!(
        map.register_outbound_if_absent(key, outbound.clone(), Some(&binding))
            .await
            .is_ok()
    );

    assert_eq!(
        map.force_authority_negative(
            logical,
            Some(DocRevision {
                iat: 93,
                hash: "outbound-rejected".to_string(),
            }),
            "AuthorityNotCurrent",
        )
        .await,
        1
    );
    assert!(outbound.is_closed());
    assert!(map.get_tunnel(key).await.is_none());
    assert_eq!(map.binding_len().await, 0);

    let (reconnect, _reconnect_peer) = test_tunnel(94);
    assert!(matches!(
        map.register_outbound_if_absent(key, reconnect.clone(), Some(&binding))
            .await,
        Err(OutboundRegisterError::AuthorityNegative(_))
    ));
    assert!(matches!(
        map.acquire_outbound(key, Some(&binding)).await,
        Err(OutboundAcquireError::AuthorityNegative(_))
    ));
    assert!(map.get_tunnel(key).await.is_none());
}

#[tokio::test]
async fn outbound_registration_keeps_first_tunnel_and_closed_tunnel_fails_fast() {
    let map = RTcpTunnelMap::new();
    let key = "local_outbound-remote";
    let (first, _first_peer) = test_tunnel(30);
    let (extra, _extra_peer) = test_tunnel(31);

    assert!(
        map.register_outbound_if_absent(key, first.clone(), None)
            .await
            .is_ok()
    );
    let existing = match map
        .register_outbound_if_absent(key, extra, None)
        .await
        .expect_err("outbound race must preserve the first registered tunnel")
    {
        OutboundRegisterError::Existing(existing) => existing,
        OutboundRegisterError::BindingConflict(conflict) => {
            panic!("unbound outbound race must not report a binding conflict: {conflict}")
        }
        OutboundRegisterError::Stopped => {
            panic!("running map must not reject outbound registration as stopped")
        }
        OutboundRegisterError::AuthorityNegative(reason) => {
            panic!("unbound outbound race must not report authority Negative: {reason}")
        }
    };
    assert!(existing.is_same_instance(&first));

    first.close().await;
    let ping_err = first.ping().await.unwrap_err();
    assert_eq!(ping_err.kind(), std::io::ErrorKind::BrokenPipe);
    let open_err = first
        .open_stream_with_timeout("closed-tunnel.test:80", Duration::from_secs(60))
        .await
        .err()
        .expect("open on a closed tunnel must fail");
    assert_eq!(open_err.kind(), std::io::ErrorKind::BrokenPipe);
    let datagram_err = first
        .create_datagram_client_with_timeout("closed-tunnel.test:80", Duration::from_secs(60))
        .await
        .err()
        .expect("datagram creation on a closed tunnel must fail");
    assert_eq!(datagram_err.kind(), std::io::ErrorKind::BrokenPipe);
}

// v4 regression: the nonce cache retention window must cover the
// full signature-acceptance window (`exp + JWT_LEEWAY_SECS`), not just
// `exp`. Before this fix the cache evicted the entry at `exp`, while
// jsonwebtoken's default leeway kept the token itself signature-valid
// until `exp + 60s` -- opening a replay gap of one full leeway window.
//
// This test feeds the cache with the same (retain_until_ts, now_ts)
// values on_new_tunnel computes in production and verifies that a
// replay at `exp + 1s` (firmly inside the leeway) is still rejected.
#[tokio::test]
async fn nonce_cache_retains_entry_past_exp_within_leeway() {
    let cache = NonceCache::new();
    let from = "did:dev:test-peer";
    let nonce = "deadbeefdeadbeefdeadbeefdeadbeef";
    let exp: u64 = 1_000_000;
    let retain_until = exp + JWT_LEEWAY_SECS;

    // Initial admission succeeds at issue time.
    let now_issue = exp - TUNNEL_TOKEN_EXP_SECS;
    assert!(
        cache
            .insert_if_fresh(from, nonce, retain_until, now_issue)
            .await
    );

    // Replay at exp + 1s -- past the token's exp claim but still
    // inside the JWT leeway window where signature validation would
    // ACCEPT the token. The nonce cache MUST still reject it.
    let now_replay = exp + 1;
    assert!(
        !cache
            .insert_if_fresh(from, nonce, retain_until, now_replay)
            .await,
        "replay within JWT leeway must be rejected; cache was pruning at exp instead of exp+leeway"
    );

    // Also verify the boundary: at exactly `retain_until` the entry
    // should still be present (retain_until is the last valid
    // timestamp).
    let now_boundary = retain_until - 1;
    assert!(
        !cache
            .insert_if_fresh(from, nonce, retain_until, now_boundary)
            .await,
        "replay at retain_until-1 must be rejected"
    );

    // Once we move strictly past the retention window the entry is
    // allowed to be evicted -- a fresh Hello with a newly-signed
    // token (and therefore a future exp/retain_until) can then reuse
    // the same (from, nonce) slot. This side of the boundary is
    // harmless because by then the original signature would also
    // have failed validation.
    let now_after = retain_until + 1;
    let new_retain_until = now_after + TUNNEL_TOKEN_EXP_SECS + JWT_LEEWAY_SECS;
    assert!(
        cache
            .insert_if_fresh(from, nonce, new_retain_until, now_after)
            .await,
        "after retain window, the same nonce bundled with a fresh token should be admissible"
    );
}

#[tokio::test]
#[ignore = "requires the Node Active fixture BNS HTTP server"]
async fn relay_node_active_bns_authority_current() {
    let path = std::env::var("BUCKYOS_ACTIVE_FIXTURE").expect("fixture path");
    let fixture: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let url = std::fs::read_to_string(format!("{path}.url")).unwrap();
    let client = name_client::NameClient::new(name_client::NameClientConfig {
        cache_backend: name_client::CacheBackend::Memory,
        enable_zone_locker: false,
        ..Default::default()
    });
    client.set_method_authority("bns", Arc::new(name_client::BaseHttpProvider::new(&url)));
    assert!(name_client::GLOBAL_NAME_CLIENT.set(client).is_ok());
    let (signing_key, pkcs8) = generate_ed25519_key();
    let local = DeviceDocument::new_by_jwk(
        "relay",
        serde_json::from_value(encode_ed25519_sk_to_pk_jwk(&signing_key)).unwrap(),
    );
    let relay = RTcpInner::new(
        local.id,
        "127.0.0.1:0".into(),
        Some(pkcs8),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let device: DeviceDocument = serde_json::from_value(fixture["device"].clone()).unwrap();
    let identity = relay.resolve_handshake_identity(&device.id).await.unwrap();
    assert_eq!(identity.trust, RtcpIdentityTrust::MethodAuthorityCurrent);
    assert_eq!(identity.semantic_did, device.id);
    assert!(identity.binds_logical_name);
    let key = name_lib::jwk_to_ed25519_pk(&device.get_default_key().unwrap()).unwrap();
    assert_eq!(identity.ed25519_pk_der, key);
}

#[tokio::test]
async fn web_target_token_uses_resolved_dev_identity() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (client_signing_key, client_pkcs8_bytes) = generate_ed25519_key();
    let client_jwk = encode_ed25519_sk_to_pk_jwk(&client_signing_key);
    let client_device_config =
        DeviceDocument::new_by_jwk("client", serde_json::from_value(client_jwk).unwrap());

    let (server_signing_key, _server_pkcs8_bytes) = generate_ed25519_key();
    let server_jwk = encode_ed25519_sk_to_pk_jwk(&server_signing_key);
    let server_device_config =
        DeviceDocument::new_by_jwk("server", serde_json::from_value(server_jwk).unwrap());
    let server_id = server_device_config.id.clone();

    let mut name_info = NameInfo::new("sn.devtests.org");
    name_info.txt.push(format!("PKX={};", server_id.id));
    add_nameinfo_cache("sn.devtests.org", name_info)
        .await
        .unwrap();

    let mut client_inner = RTcpInner::new(
        client_device_config.id,
        "127.0.0.1:19083".to_string(),
        Some(client_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    client_inner.security.peer_identity.dns_txt_bootstrap = true;

    let state = client_inner
        .generate_tunnel_token("did:web:sn.devtests.org".to_string())
        .await
        .unwrap();
    let claims = decode_jwt_claim_without_verify(&state.token).unwrap();

    assert_eq!(
        claims.get("to").and_then(|v| v.as_str()),
        Some("sn.devtests.org")
    );
    assert_eq!(state.responder_did, "sn.devtests.org");
    assert_eq!(state.responder_canonical_did, server_id.to_string());
    assert_eq!(state.responder_trust, RtcpIdentityTrust::DnsTxtBootstrap);
    RTcpInner::validate_hello_target(
        "sn.devtests.org",
        server_id.to_string().as_str(),
        "sn.devtests.org",
        "sn.devtests.org",
        &server_id,
    )
    .unwrap();
}

#[tokio::test]
async fn test_rtcp_raw_hostname_handshake_ignores_bridge_config() {
    const BRIDGE_ENV: &str = "RTCP_RAW_HOSTNAME_TEST_BRIDGE";
    let Ok(bridge) = std::env::var(BRIDGE_ENV) else {
        // Bridge configuration is process-global and write-once. Run each
        // configuration in a child so other tests cannot set it first.
        for bridge in ["ood-bridge.example", "sn-bridge.example"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        module_path!(),
                        "::test_rtcp_raw_hostname_handshake_ignores_bridge_config"
                    )
                    .strip_prefix("cyfs_gateway_lib::")
                    .unwrap(),
                    "--nocapture",
                ])
                .env(BRIDGE_ENV, bridge)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "bridge {bridge}:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        }
        return;
    };
    KNOWN_WEB3_BRIDGE_CONFIG
        .set(HashMap::from([("bns".to_string(), bridge.clone())]))
        .unwrap();

    let (client_config, client_key) = test_device_config("raw-client");
    let (server_config, server_key) = test_device_config("raw-server");
    let client_did = DID::new("bns", "ood1.alice");
    let server_did = DID::new("bns", "ood1.bob");
    assert_eq!(client_did.to_host_name(), format!("ood1.alice.{bridge}"));
    assert_eq!(server_did.to_host_name(), format!("ood1.bob.{bridge}"));
    let client = RTcpInner::new(
        client_did.clone(),
        "127.0.0.1:2980".to_string(),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let server = RTcpInner::new(
        server_did.clone(),
        "127.0.0.1:2981".to_string(),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    // Resolve the key DID locally, then supply the semantic BNS target;
    // this exercises the handshake without depending on a live resolver.
    let mut identity = server
        .resolve_handshake_identity(&server_config.id)
        .await
        .unwrap();
    identity.semantic_did = server_did.clone();
    let state = client.generate_tunnel_token_for_identity(identity).unwrap();
    let client_pk = jwk_to_ed25519_pk(&client_config.get_default_key().unwrap()).unwrap();
    let (client_xpub, claims) = RTcpInner::verify_hello_token(
        &state.token,
        &DecodingKey::from_ed_der(&client_pk),
        Some("ood1.alice.bns.did"),
    )
    .unwrap();
    assert_eq!(claims.to, "ood1.bob.bns.did");
    assert_eq!(claims.canonical_to, server_config.id.to_string());
    let hello = RTcpHelloBody {
        from_id: client_did.to_string(),
        to_id: server_did.to_string(),
        my_port: claims.listen_port,
        tunnel_token: Some(state.token.clone()),
        device_doc_jwt: None,
    };
    RTcpInner::validate_hello_signed_bindings(&claims, &hello).unwrap();
    RTcpInner::validate_hello_target(
        &claims.to,
        &claims.canonical_to,
        &hello.to_id,
        &server_did.to_raw_host_name(),
        &server_config.id,
    )
    .unwrap();
    let mut bridge_claims = claims.clone();
    bridge_claims.from = client_did.to_host_name();
    assert!(RTcpInner::validate_hello_signed_bindings(&bridge_claims, &hello).is_err());
    assert!(
        RTcpInner::validate_hello_target(
            &server_did.to_host_name(),
            &claims.canonical_to,
            &hello.to_id,
            &server_did.to_raw_host_name(),
            &server_config.id,
        )
        .is_err()
    );

    let (ack, server_secret, _, _) = server
        .generate_ack_token(&claims.from, &claims.xpub, &claims.to)
        .await
        .unwrap();
    let (server_xpub, ack_claims) = RTcpInner::verify_ack_token(
        &ack,
        &DecodingKey::from_ed_der(&state.responder_ed25519_pk_der),
        &state.responder_did,
        &client_did.to_raw_host_name(),
        &state.my_xpub_hex,
    )
    .unwrap();
    let client_keys = RTcpInner::derive_session_secrets(
        state.my_secret,
        server_xpub,
        &client_did.to_raw_host_name(),
        &state.responder_did,
        &state.initiator_canonical_did,
        &state.responder_canonical_did,
        &state.my_xpub_hex,
        &ack_claims.xpub,
        &state.my_nonce_hex,
        &ack_claims.nonce,
    );
    let server_keys = RTcpInner::derive_session_secrets(
        server_secret,
        client_xpub,
        &claims.from,
        &claims.to,
        &client_config.id.to_string(),
        &server_config.id.to_string(),
        &claims.xpub,
        &ack_claims.xpub,
        &claims.nonce,
        &ack_claims.nonce,
    );
    assert_eq!(client_keys, server_keys);
}

fn ed25519_test_keys() -> (EncodingKey, DecodingKey) {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("key-test", serde_json::from_value(jwk).unwrap());
    let default_key = device_config.get_default_key().unwrap();
    let public_key = jwk_to_ed25519_pk(&default_key).unwrap();
    (
        EncodingKey::from_ed_der(&pkcs8_bytes),
        DecodingKey::from_ed_der(&public_key),
    )
}

#[test]
fn test_rtcp_verify_hello_token_rejects_from_binding_and_bad_xpub() {
    let (encoding_key, decoding_key) = ed25519_test_keys();
    let now = buckyos_get_unix_timestamp();
    let payload = TunnelTokenPayload {
        aud: RTCP_HELLO_AUD.to_string(),
        to: "responder.example.com".to_string(),
        canonical_to: DID::new("dev", "responder-key").to_string(),
        from: "initiator.example.com".to_string(),
        listen_port: 2981,
        xpub: hex::encode([1u8; 32]),
        iat: now,
        exp: now + TUNNEL_TOKEN_EXP_SECS,
        nonce: hex::encode([2u8; 16]),
    };
    let token = RTcpInner::sign_jwt(&encoding_key, &payload).unwrap();

    RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example.com"))
        .unwrap();

    let err =
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("attacker.example.com"))
            .unwrap_err();
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("not match expected"),
        "unexpected error: {}",
        err
    );

    let mut bad_xpub = payload.clone();
    bad_xpub.xpub = "abcd".to_string();
    let bad_xpub_token = RTcpInner::sign_jwt(&encoding_key, &bad_xpub).unwrap();
    let err = RTcpInner::verify_hello_token(
        &bad_xpub_token,
        &decoding_key,
        Some("initiator.example.com"),
    )
    .unwrap_err();
    assert!(
        matches!(err, TunnelError::ReasonError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("x25519 pub key"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn test_rtcp_v4_token_time_audience_and_listen_port_contract() {
    let (encoding_key, decoding_key) = ed25519_test_keys();
    let now = buckyos_get_unix_timestamp();
    let base = TunnelTokenPayload {
        aud: RTCP_HELLO_AUD.to_string(),
        to: "responder.example".to_string(),
        canonical_to: DID::new("dev", "responder-key").to_string(),
        from: "initiator.example".to_string(),
        listen_port: 2980,
        xpub: hex::encode([11u8; 32]),
        iat: now,
        exp: now + TUNNEL_TOKEN_EXP_SECS,
        nonce: hex::encode([12u8; 16]),
    };

    let mut old_audience = base.clone();
    old_audience.aud = "buckyos-rtcp-v2-hello".to_string();
    let token = RTcpInner::sign_jwt(&encoding_key, &old_audience).unwrap();
    assert!(
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example"),)
            .is_err()
    );

    let mut future = base.clone();
    future.iat = now + JWT_LEEWAY_SECS + 1;
    future.exp = future.iat + TUNNEL_TOKEN_EXP_SECS;
    let token = RTcpInner::sign_jwt(&encoding_key, &future).unwrap();
    assert!(
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example"),)
            .unwrap_err()
            .to_string()
            .contains("future")
    );

    let mut reversed = base.clone();
    reversed.exp = reversed.iat - 1;
    let token = RTcpInner::sign_jwt(&encoding_key, &reversed).unwrap();
    assert!(
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example"),)
            .is_err()
    );

    let mut overlong = base.clone();
    overlong.exp = overlong.iat + TUNNEL_TOKEN_EXP_SECS + 1;
    let token = RTcpInner::sign_jwt(&encoding_key, &overlong).unwrap();
    assert!(
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example"),)
            .unwrap_err()
            .to_string()
            .contains("lifetime")
    );

    let mut missing_iat = serde_json::to_value(&base).unwrap();
    missing_iat.as_object_mut().unwrap().remove("iat");
    let token = RTcpInner::sign_jwt(&encoding_key, &missing_iat).unwrap();
    assert!(
        RTcpInner::verify_hello_token(&token, &decoding_key, Some("initiator.example"),)
            .is_err()
    );

    let mut hello = RTcpHelloBody {
        from_id: "did:web:initiator.example".to_string(),
        to_id: "did:web:responder.example".to_string(),
        my_port: base.listen_port,
        tunnel_token: None,
        device_doc_jwt: None,
    };
    RTcpInner::validate_hello_signed_bindings(&base, &hello).unwrap();
    hello.my_port += 1;
    assert!(
        RTcpInner::validate_hello_signed_bindings(&base, &hello)
            .unwrap_err()
            .contains("listen_port")
    );

    let mut bns_claims = base.clone();
    bns_claims.from = "ood1.issue39.bns.did".to_string();
    let bns_hello = RTcpHelloBody {
        from_id: "did:bns:ood1.issue39".to_string(),
        to_id: "did:web:sn.devtests.org".to_string(),
        my_port: bns_claims.listen_port,
        tunnel_token: None,
        device_doc_jwt: None,
    };
    RTcpInner::validate_hello_signed_bindings(&bns_claims, &bns_hello).unwrap();

    bns_claims.from = "ood1.other-zone.bns.did".to_string();
    assert!(
        RTcpInner::validate_hello_signed_bindings(&bns_claims, &bns_hello)
            .unwrap_err()
            .contains("does not match")
    );
}

#[test]
fn test_rtcp_verify_ack_token_rejects_identity_and_peer_xpub_mismatch() {
    let (encoding_key, decoding_key) = ed25519_test_keys();
    let expected_from = "responder.example.com";
    let expected_to = "initiator.example.com";
    let expected_peer_xpub = hex::encode([7u8; 32]);
    let now = buckyos_get_unix_timestamp();
    let payload = TunnelAckTokenPayload {
        aud: RTCP_HELLO_ACK_AUD.to_string(),
        to: expected_to.to_string(),
        from: expected_from.to_string(),
        xpub: hex::encode([8u8; 32]),
        peer_xpub: expected_peer_xpub.clone(),
        iat: now,
        exp: now + TUNNEL_TOKEN_EXP_SECS,
        nonce: hex::encode([9u8; 16]),
    };
    let token = RTcpInner::sign_jwt(&encoding_key, &payload).unwrap();

    RTcpInner::verify_ack_token(
        &token,
        &decoding_key,
        expected_from,
        expected_to,
        &expected_peer_xpub,
    )
    .unwrap();

    let mut wrong_from = payload.clone();
    wrong_from.from = "other-responder.example.com".to_string();
    let token = RTcpInner::sign_jwt(&encoding_key, &wrong_from).unwrap();
    assert!(
        RTcpInner::verify_ack_token(
            &token,
            &decoding_key,
            expected_from,
            expected_to,
            &expected_peer_xpub,
        )
        .unwrap_err()
        .to_string()
        .contains("from")
    );

    let mut wrong_to = payload.clone();
    wrong_to.to = "other-initiator.example.com".to_string();
    let token = RTcpInner::sign_jwt(&encoding_key, &wrong_to).unwrap();
    assert!(
        RTcpInner::verify_ack_token(
            &token,
            &decoding_key,
            expected_from,
            expected_to,
            &expected_peer_xpub,
        )
        .unwrap_err()
        .to_string()
        .contains("to")
    );

    let mut wrong_peer_xpub = payload.clone();
    wrong_peer_xpub.peer_xpub = hex::encode([10u8; 32]);
    let token = RTcpInner::sign_jwt(&encoding_key, &wrong_peer_xpub).unwrap();
    assert!(
        RTcpInner::verify_ack_token(
            &token,
            &decoding_key,
            expected_from,
            expected_to,
            &expected_peer_xpub,
        )
        .unwrap_err()
        .to_string()
        .contains("peer_xpub")
    );
}

#[tokio::test]
async fn test_rtcp_validate_hello_target_rejects_wrong_canonical_target() {
    let this_host = "this.example.com";
    let this_dev_did = DID::new("dev", "hello-target-reject-dev");
    RTcpInner::validate_hello_target(
        this_host,
        this_dev_did.to_string().as_str(),
        "did:web:this.example.com",
        this_host,
        &this_dev_did,
    )
    .unwrap();

    let err = RTcpInner::validate_hello_target(
        this_host,
        this_dev_did.to_string().as_str(),
        "did:web:this.example.com:other-device",
        this_host,
        &this_dev_did,
    )
    .unwrap_err();
    assert!(
        err.contains("DID URL/path forms"),
        "unexpected error: {}",
        err
    );

    let err = RTcpInner::validate_hello_target(
        "other.test.did",
        DID::new("dev", "different-key").to_string().as_str(),
        "did:test:other",
        this_host,
        &this_dev_did,
    )
    .unwrap_err();
    assert!(
        err.contains("not this device") || err.contains("not a valid DID"),
        "unexpected error: {}",
        err
    );
}

#[tokio::test]
async fn test_rtcp_validate_hello_target_accepts_this_dev_did_forms() {
    // token.to 固定使用 DID 的 raw hostname 形式；Hello.to_id 可保留
    // did:dev 字符串形式。
    let (device_config, _pkcs8_bytes) = test_device_config("hello-target-dev");
    let this_dev_did = device_config.id.clone();
    let this_host = "sn.devtests.org";

    RTcpInner::validate_hello_target(
        this_dev_did.to_raw_host_name().as_str(),
        this_dev_did.to_string().as_str(),
        this_dev_did.to_string().as_str(),
        this_host,
        &this_dev_did,
    )
    .unwrap();
    // 逻辑 did 的字符串形式(this_host 的 did:web 形式)同样接受。
    RTcpInner::validate_hello_target(
        this_host,
        this_dev_did.to_string().as_str(),
        "did:web:sn.devtests.org",
        this_host,
        &this_dev_did,
    )
    .unwrap();

    // 其它设备的 did:dev 仍然拒绝。
    let (other_config, _other_pkcs8_bytes) = test_device_config("hello-target-other");
    let err = RTcpInner::validate_hello_target(
        other_config.id.to_raw_host_name().as_str(),
        other_config.id.to_string().as_str(),
        other_config.id.to_string().as_str(),
        this_host,
        &this_dev_did,
    )
    .unwrap_err();
    assert!(err.contains("not this device"), "unexpected error: {}", err);
}

#[test]
fn test_rtcp_struct_creation() {
    // 测试RTcp结构体的创建
    let did = DID::new("test", "device1");
    let listener = Arc::new(MockRTcpListener::new());

    let _rtcp = RTcp::new(
        did.clone(),
        "127.0.0.1:8000".to_string(),
        None,
        None,
        listener,
    );

    // 由于RTcp的大部分功能通过公共方法暴露
    // 这里可以添加更多针对公共方法的测试
    // 目前只验证基本创建
    assert!(true);
}

fn test_device_config(name: &str) -> (DeviceDocument, [u8; 48]) {
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    (
        DeviceDocument::new_by_jwk(name, serde_json::from_value(jwk).unwrap()),
        pkcs8_bytes,
    )
}

fn test_named_device_identity(name: &str) -> (DID, DID, [u8; 48], String) {
    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let (device_signing_key, device_pkcs8_bytes) = generate_ed25519_key();
    let device_jwk = encode_ed25519_sk_to_pk_jwk(&device_signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk(name, serde_json::from_value(device_jwk).unwrap());
    let device_dev_did = device_config.id.clone();
    let logical_did = DID::new("test", name);
    device_config.id = logical_did.clone();
    device_config.owner = owner_config.id;
    let device_doc_jwt = match device_config
        .encode(Some(&owner_private_key))
        .expect("test device document signing failed")
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("signed test device document must be JWT"),
    };

    (
        logical_did,
        device_dev_did,
        device_pkcs8_bytes,
        device_doc_jwt,
    )
}

async fn cache_test_device(device_config: &DeviceDocument) {
    let did_doc_value = serde_json::to_value(device_config).unwrap();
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
}

fn unused_tcp_port() -> u16 {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn wait_for_available_handshake_permits(server: &RTcp, expected: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if server.inner.pending_handshakes.available_permits() == expected {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for {expected} available handshake permit(s); found {}",
            server.inner.pending_handshakes.available_permits()
        )
    });
}

async fn assert_connection_closed_within(stream: &mut TcpStream, duration: Duration) {
    let mut byte = [0u8; 1];
    match tokio::time::timeout(duration, stream.read(&mut byte))
        .await
        .expect("RTCP connection was not closed within the expected deadline")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("server unexpectedly wrote {n} byte(s) before closing connection"),
    }
}

async fn wait_for_current_tunnel(
    tunnel_map: &RTcpTunnelMap,
    tunnel_key: &str,
    different_from: Option<u64>,
) -> RTcpTunnel {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(tunnel) = tunnel_map.get_tunnel(tunnel_key).await {
                if different_from
                    .map(|instance_id| tunnel.instance_id() != instance_id)
                    .unwrap_or(true)
                {
                    break tunnel;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("timed out waiting for current RTcp tunnel")
}

async fn add_rtcp_alias(name: &str, dev_did: &DID) {
    let mut name_info = NameInfo::from_address(name, "127.0.0.1".parse().unwrap());
    name_info.txt.push(format!("PKX={};", dev_did.id));
    add_nameinfo_cache(name, name_info).await.unwrap();
}

fn enable_txt_bootstrap(rtcp: &mut RTcp) {
    let mut security = RtcpSecurityConfig::default();
    security.peer_identity.dns_txt_bootstrap = true;
    rtcp.set_security_config(security).unwrap();
}

fn allow_anonymous(rtcp: &mut RTcp) {
    let mut security = rtcp.inner.security.clone();
    security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    rtcp.set_security_config(security).unwrap();
}

fn allow_named_key_fallback(rtcp: &mut RTcp) {
    let mut security = RtcpSecurityConfig::default();
    security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    security.inbound_admission.named_min_relation = RtcpNamedMinRelation::Any;
    rtcp.set_security_config(security).unwrap();
}

#[tokio::test]
async fn cross_zone_nat_skips_relay_ipv4_and_keeps_native_ipv6() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let zone_did = DID::new("rtcpnat", "remote.zone");
    let owner_did = DID::new("rtcpnat", "remote");
    let (owner_key, secret) = test_device_config("owner");
    let signer = EncodingKey::from_ed_der(&secret);
    let owner = OwnerDocument::new(
        owner_did.clone(),
        "remote".into(),
        "remote@rtcpnat".into(),
        owner_key.get_default_key().unwrap(),
    );
    let (mut gateway, _) = test_device_config("ood1");
    gateway.id = DID::new("rtcpnat", "ood1.remote.zone");
    gateway.owner = owner_did.clone();
    gateway.zone_did = Some(zone_did.clone());
    gateway.net_id = Some("nat".into());
    let mut zone = ZoneDocument::new(
        zone_did.clone(),
        owner_did.clone(),
        owner_key.get_default_key().unwrap(),
    );
    zone.sn = Some("sn.example".into());
    zone.oods = vec!["ood1".parse().unwrap()];
    zone.devices.insert("ood1".into(), gateway);
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        &zone_did.method,
        Arc::new(TestAuthorityProvider {
            docs: vec![
                (
                    owner_did.clone(),
                    "owner".into(),
                    owner.encode(Some(&signer)).unwrap(),
                ),
                (
                    zone_did.clone(),
                    "zone".into(),
                    zone.encode(Some(&signer)).unwrap(),
                ),
            ],
            negatives: vec![(zone_did.clone(), "device".into(), DocumentStatus::Missing)],
            owner_bindings: vec![(zone_did.clone(), owner_did)],
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let name = zone_did.to_string();
    let mut info = NameInfo::from_address(&name, addr.ip());
    info.address.push("::ffff:127.0.0.1".parse().unwrap());
    add_nameinfo_cache(&name, info.clone()).await.unwrap();
    let (local, key) = test_device_config("local");
    let mut inner = RTcpInner::new(
        local.id,
        "127.0.0.1:0".into(),
        Some(key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.this_zone_did = Some(DID::new("rtcpnat", "local.zone"));
    let inner = Arc::new(inner);
    let target = format!("{}:{}", zone_did.to_host_name(), addr.port());
    tokio::select! {
        biased;
        _ = listener.accept() => panic!("RTCP dialed the SN relay as the remote OOD"),
        result = inner.create_tunnel(Some(&target)) => {
            let err = result.err().expect("a relay-only address cannot create a tunnel");
            assert!(
                matches!(&err, TunnelError::ConnectError(reason) if reason.contains("no direct RTCP address")),
                "{err:?}"
            );
        }
    }
    let direct = "2001:db8::123".parse().unwrap();
    info.address.push(direct);
    add_nameinfo_cache(&name, info).await.unwrap();
    let identity = inner.resolve_handshake_identity(&zone_did).await.unwrap();
    assert_eq!(
        identity.address_resolution.resolve_ips().await.unwrap(),
        vec![direct]
    );
}

#[tokio::test]
async fn self_tunnel_targets_never_dial_or_open_bootstrap() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (mut device, key) = test_device_config("ood1");
    let dev_did = device.id.clone();
    let zone_did = DID::new("rtcpself", "local-zone");
    device.id = DID::new("rtcpself", "ood1.local-zone");
    let mut zone = ZoneDocument::new(
        zone_did.clone(),
        device.owner.clone(),
        device.get_default_key().unwrap(),
    );
    zone.oods = vec!["ood1".parse().unwrap()];
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        &zone_did.method,
        Arc::new(TestAuthorityProvider {
            docs: vec![
                (
                    zone_did.clone(),
                    "zone".into(),
                    EncodedDocument::JsonLd(serde_json::to_value(zone).unwrap()),
                ),
                (
                    device.id.clone(),
                    "device".into(),
                    EncodedDocument::JsonLd(serde_json::to_value(&device).unwrap()),
                ),
            ],
            negatives: vec![(zone_did.clone(), "device".into(), DocumentStatus::Missing)],
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let port = addr.port();
    for did in [&dev_did, &device.id, &zone_did] {
        let name = did.to_string();
        add_nameinfo_cache(&name, NameInfo::from_address(&name, addr.ip()))
            .await
            .unwrap();
    }
    let mut rtcp = RTcp::new(
        device.id.clone(),
        "127.0.0.1:0".into(),
        Some(key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let builder = Arc::new(FailingBootstrapTunnelBuilder::default());
    let manager = TunnelManager::new();
    manager.register_tunnel_builder("mockrelay", builder.clone());
    rtcp.set_tunnel_manager(manager.clone());
    manager.register_tunnel_builder(
        "rtcp",
        Arc::new(TestRtcpTunnelBuilder {
            inner: rtcp.inner.clone(),
            create_count: None,
        }),
    );
    let relay = Url::parse("mockrelay://relay.example/").unwrap();
    let local_url = Url::parse(&format!("rtcp://{}:{port}/", zone_did.to_host_name())).unwrap();
    let (other, _) = test_device_config("bootstrap-peer");
    for target in [
        format!("{}:{port}", dev_did.to_string()),
        format!("{}:{port}", device.id.to_host_name()),
        format!("{}:{port}", zone_did.to_host_name()),
        build_rtcp_nested_remote_stack_id(&relay, &dev_did.to_host_name(), Some(port)),
        build_rtcp_nested_remote_stack_id(&local_url, &other.id.to_host_name(), Some(port)),
    ] {
        tokio::select! {
            biased;
            _ = tcp.accept() => panic!("unexpected TCP connection for {target}"),
            result = rtcp.create_tunnel(Some(&target)) => {
                let err = result.err().expect("self tunnel unexpectedly created");
                assert!(matches!(err, TunnelError::SelfTunnel(_)), "{target}: {err}");
            }
        }
    }
    manager.remove_tunnel_builder("rtcp");
    let status = rtcp
        .probe_url(&local_url, &TunnelProbeOptions::default())
        .await
        .unwrap();
    assert_eq!(
        status.state,
        crate::tunnel_url_status::TunnelUrlState::Unreachable
    );
    assert!(status.failure_reason.unwrap().contains("self tunnel"));
    assert_eq!(builder.create_count.load(Ordering::SeqCst), 0);
    assert_eq!(builder.open_count.load(Ordering::SeqCst), 0);
    assert_eq!(rtcp.inner.tunnel_map.primary_len().await, 0);
}

#[tokio::test]
async fn self_tunnel_hello_is_closed_before_hello_ack() {
    let (device, key) = test_device_config("self-hello");
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let mut rtcp = RTcp::new(
        device.id.clone(),
        addr.to_string(),
        Some(key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp);
    let id = device.id.to_string();
    let state = rtcp.inner.generate_tunnel_token(id.clone()).await.unwrap();
    let hello = RTcpHelloPackage::new(1, id.clone(), id, addr.port(), Some(state.token), None);
    let mut peer = TcpStream::connect(addr).await.unwrap();
    let (stream, _) = tcp.accept().await.unwrap();
    let (established, ()) = tokio::join!(
        rtcp.inner.on_new_tunnel(stream, hello),
        assert_connection_closed_within(&mut peer, Duration::from_secs(2)),
    );
    assert!(established.is_none());
    assert_eq!(rtcp.inner.tunnel_map.primary_len().await, 0);
}

#[tokio::test]
async fn test_rtcp_bootstrap_url_requires_tunnel_manager() {
    let bootstrap_url = Url::parse("tcp://127.0.0.1:9/bootstrap").unwrap();
    let (remote_config, _) = test_device_config("bootstrap-remote");
    let remote = remote_config.id.to_string();
    let stack_id = build_rtcp_nested_remote_stack_id(&bootstrap_url, &remote, Some(2981));
    let inner = RTcpInner::new(
        DID::new("dev", "local-dev-without-sk-for-bootstrap-test"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let inner = Arc::new(inner);

    let err = match inner.create_tunnel(Some(&stack_id)).await {
        Ok(_) => panic!("bootstrap tunnel creation should fail without tunnel_manager"),
        Err(err) => err,
    };

    assert!(
        matches!(err, TunnelError::ReasonError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("tunnel_manager is not set"),
        "unexpected error: {}",
        err
    );
    assert!(
        inner
            .tunnel_map
            .get_tunnel(
                &inner
                    .compute_tunnel_key(&parse_rtcp_stack_id(&stack_id).unwrap())
                    .await
                    .unwrap()
            )
            .await
            .is_none(),
        "failed bootstrap setup must not register a tunnel"
    );
}

#[tokio::test]
async fn test_rtcp_bootstrap_stream_open_failure_does_not_register_tunnel() {
    let create_count = Arc::new(AtomicUsize::new(0));
    let open_count = Arc::new(AtomicUsize::new(0));
    let tunnel_manager = TunnelManager::new();
    tunnel_manager.register_tunnel_builder(
        "mockfail",
        Arc::new(FailingBootstrapTunnelBuilder {
            create_count: create_count.clone(),
            open_count: open_count.clone(),
            ..Default::default()
        }),
    );

    let bootstrap_url = Url::parse("mockfail://bootstrap.example/rtcp-bearing").unwrap();
    let (remote_config, _) = test_device_config("bootstrap-fail-remote");
    let remote = remote_config.id.to_string();
    let stack_id = build_rtcp_nested_remote_stack_id(&bootstrap_url, &remote, Some(2981));
    let mut inner = RTcpInner::new(
        DID::new("dev", "local-dev-without-sk-for-bootstrap-fail-test"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.tunnel_manager = Some(tunnel_manager);
    let inner = Arc::new(inner);

    let err = match inner.create_tunnel(Some(&stack_id)).await {
        Ok(_) => panic!("bootstrap tunnel creation should fail when bootstrap stream fails"),
        Err(err) => err,
    };

    assert!(
        matches!(err, TunnelError::ConnectError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("open bootstrap stream"),
        "unexpected error: {}",
        err
    );
    assert_eq!(create_count.load(Ordering::SeqCst), 1);
    assert_eq!(open_count.load(Ordering::SeqCst), 1);
    assert!(
        inner
            .tunnel_map
            .get_tunnel(
                &inner
                    .compute_tunnel_key(&parse_rtcp_stack_id(&stack_id).unwrap())
                    .await
                    .unwrap()
            )
            .await
            .is_none(),
        "failed bootstrap stream setup must not register a tunnel"
    );
}

#[tokio::test]
async fn test_rtcp_tunnel_key_separates_direct_and_bootstrap_paths() {
    let (local_config, local_pkcs8_bytes) = test_device_config("key-local");
    let (remote_config, _) = test_device_config("key-remote");
    let inner = RTcpInner::new(
        local_config.id.clone(),
        "127.0.0.1:0".to_string(),
        Some(local_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let remote = remote_config.id.to_string();
    let direct = parse_rtcp_stack_id(&format!("{}:2981", remote)).unwrap();
    let bootstrap_a = Url::parse("rtcp://relay-a.example.com:2993/remote:2981").unwrap();
    let bootstrap_b = Url::parse("rtcp://relay-b.example.com:2993/remote:2981").unwrap();
    let nested_a = parse_rtcp_stack_id(&build_rtcp_nested_remote_stack_id(
        &bootstrap_a,
        &remote,
        Some(2981),
    ))
    .unwrap();
    let nested_b = parse_rtcp_stack_id(&build_rtcp_nested_remote_stack_id(
        &bootstrap_b,
        &remote,
        Some(2981),
    ))
    .unwrap();

    let direct_key = inner.compute_tunnel_key(&direct).await.unwrap();
    let nested_a_key = inner.compute_tunnel_key(&nested_a).await.unwrap();
    let nested_b_key = inner.compute_tunnel_key(&nested_b).await.unwrap();

    assert_ne!(direct_key, nested_a_key);
    assert_ne!(nested_a_key, nested_b_key);
    assert_eq!(
        direct_key,
        format!(
            "{}_{}",
            local_config.id.to_string(),
            remote_config.id.to_string()
        )
    );
    assert!(!direct_key.contains("|bootstrap="));
    assert!(nested_a_key.contains("|bootstrap=rtcp://relay-a.example.com:2993/remote:2981"));
    assert!(nested_b_key.contains("|bootstrap=rtcp://relay-b.example.com:2993/remote:2981"));
}

#[tokio::test]
async fn test_rtcp_tunnel_key_uses_resolved_dev_did_for_name_reset() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (local_config, local_pkcs8_bytes) = test_device_config("name-reset-local");
    let (dev_a_config, dev_a_pkcs8_bytes) = test_device_config("name-reset-a");
    let (dev_b_config, dev_b_pkcs8_bytes) = test_device_config("name-reset-b");
    let alias = "rtcp-name-reset.devtests.org";

    let (port_local, port_a, port_b) = {
        let local = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let a = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let b = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        (
            local.local_addr().unwrap().port(),
            a.local_addr().unwrap().port(),
            b.local_addr().unwrap().port(),
        )
    };

    let mut rtcp_local = RTcp::new(
        local_config.id.clone(),
        format!("127.0.0.1:{}", port_local),
        Some(local_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    enable_txt_bootstrap(&mut rtcp_local);
    allow_anonymous(&mut rtcp_local);
    set_peer_identity_fresh_for(&mut rtcp_local, Duration::ZERO);
    rtcp_local.start().await.unwrap();

    let mut rtcp_a = RTcp::new(
        dev_a_config.id.clone(),
        format!("127.0.0.1:{}", port_a),
        Some(dev_a_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp_a);
    rtcp_a.start().await.unwrap();

    add_rtcp_alias(alias, &dev_a_config.id).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let stack_id_a = format!("{}:{}", alias, port_a);
    let tunnel_a = rtcp_local
        .create_tunnel(Some(stack_id_a.as_str()))
        .await
        .unwrap();
    tunnel_a.ping().await.unwrap();
    let key_a = rtcp_local
        .inner
        .compute_tunnel_key(&parse_rtcp_stack_id(&stack_id_a).unwrap())
        .await
        .unwrap();
    assert!(key_a.ends_with(dev_a_config.id.to_string().as_str()));

    let mut rtcp_b = RTcp::new(
        dev_b_config.id.clone(),
        format!("127.0.0.1:{}", port_b),
        Some(dev_b_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp_b);
    rtcp_b.start().await.unwrap();
    add_rtcp_alias(alias, &dev_b_config.id).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    let stack_id_b = format!("{}:{}", alias, port_b);
    // A's tunnel is still up, so the call that notices the reset is still
    // served by it while the name is revalidated; the next one follows the
    // name to B.
    rtcp_local
        .create_tunnel(Some(stack_id_b.as_str()))
        .await
        .unwrap();
    let alias_did = parse_rtcp_stack_id(&stack_id_b).unwrap().did.to_string();
    wait_for_peer_identity(&rtcp_local, &alias_did, Some(&dev_b_config.id)).await;
    let tunnel_b = rtcp_local
        .create_tunnel(Some(stack_id_b.as_str()))
        .await
        .unwrap();
    tunnel_b.ping().await.unwrap();
    let key_b = rtcp_local
        .inner
        .compute_tunnel_key(&parse_rtcp_stack_id(&stack_id_b).unwrap())
        .await
        .unwrap();

    assert_ne!(key_a, key_b);
    assert!(key_b.ends_with(dev_b_config.id.to_string().as_str()));
    assert!(
        rtcp_local
            .inner
            .tunnel_map
            .get_tunnel(&key_a)
            .await
            .is_some()
    );
    assert!(
        rtcp_local
            .inner
            .tunnel_map
            .get_tunnel(&key_b)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn test_rtcp_name_and_dev_did_share_tunnel_key_for_same_device() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (local_config, local_pkcs8_bytes) = test_device_config("name-dev-key-local");
    let (remote_config, _) = test_device_config("name-dev-key-remote");
    let alias = "rtcp-same-dev.devtests.org";
    add_rtcp_alias(alias, &remote_config.id).await;

    let mut inner = RTcpInner::new(
        local_config.id.clone(),
        "127.0.0.1:0".to_string(),
        Some(local_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.security.peer_identity.dns_txt_bootstrap = true;
    let by_name = parse_rtcp_stack_id(&format!("{}:2981", alias)).unwrap();
    let by_dev =
        parse_rtcp_stack_id(&format!("{}:2981", remote_config.id.to_string())).unwrap();
    let by_dev_host =
        parse_rtcp_stack_id(&format!("{}:2981", remote_config.id.to_host_name())).unwrap();

    let key_by_name = inner.compute_tunnel_key(&by_name).await.unwrap();
    assert_eq!(
        key_by_name,
        inner.compute_tunnel_key(&by_dev).await.unwrap()
    );
    assert_eq!(
        key_by_name,
        inner.compute_tunnel_key(&by_dev_host).await.unwrap()
    );
}

#[tokio::test]
async fn test_rtcp_second_logical_name_to_same_dev_is_rejected() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("one-binding-server");
    let (client_config, client_key) = test_device_config("one-binding-client");
    cache_test_device(&server_config).await;
    cache_test_device(&client_config).await;
    let alias_a = "rtcp-one-binding-a.devtests.org";
    let alias_b = "rtcp-one-binding-b.devtests.org";
    add_rtcp_alias(alias_a, &server_config.id).await;
    add_rtcp_alias(alias_b, &server_config.id).await;

    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_named_key_fallback(&mut server);
    server.start().await.unwrap();
    let mut client = RTcp::new(
        client_config.id.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    enable_txt_bootstrap(&mut client);
    client.start().await.unwrap();

    // Two logical names resolving to the same DEV DID share the canonical
    // tunnel key by construction...
    let by_alias_a = parse_rtcp_stack_id(&format!("{}:{}", alias_a, server_port)).unwrap();
    let by_alias_b = parse_rtcp_stack_id(&format!("{}:{}", alias_b, server_port)).unwrap();
    assert_eq!(
        client.inner.compute_tunnel_key(&by_alias_a).await.unwrap(),
        client.inner.compute_tunnel_key(&by_alias_b).await.unwrap()
    );

    let first_handle = client
        .create_tunnel(Some(&format!("{}:{}", alias_a, server_port)))
        .await
        .unwrap();
    first_handle.ping().await.unwrap();

    let client_tunnel_key = format!(
        "{}_{}",
        client_config.id.to_string(),
        server_config.id.to_string()
    );
    let bound_instance =
        wait_for_current_tunnel(&client.inner.tunnel_map, &client_tunnel_key, None)
            .await
            .instance_id();

    // ...but two names for one device is invalid device modeling under
    // the one-to-one binding: the second name is rejected explicitly
    // instead of silently reusing the first name's tunnel.
    let err = match client
        .create_tunnel(Some(&format!("{}:{}", alias_b, server_port)))
        .await
    {
        Ok(_) => panic!("second logical name to the same canonical dev must be rejected"),
        Err(err) => err,
    };
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("one-to-one name binding")
            && err.to_string().contains("rtcp-one-binding-a"),
        "unexpected error: {}",
        err
    );

    // The legitimate binding's tunnel stays untouched, and direct did:dev
    // addressing is not a second logical name: it keeps sharing the
    // device tunnel.
    let dev_handle = client
        .create_tunnel(Some(&format!(
            "{}:{}",
            server_config.id.to_host_name(),
            server_port
        )))
        .await
        .unwrap();
    dev_handle.ping().await.unwrap();
    assert_eq!(
        client
            .inner
            .tunnel_map
            .get_tunnel(&client_tunnel_key)
            .await
            .unwrap()
            .instance_id(),
        bound_instance
    );
    assert_eq!(
        client
            .inner
            .tunnel_map
            .bound_logical_for_dev(&server_config.id.to_string())
            .await,
        Some(by_alias_a.did.to_string())
    );
}

#[tokio::test]
async fn outbound_name_then_dev_creation_reuses_existing_tunnel() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("reuse-server");
    let (client_config, client_key) = test_device_config("reuse-client");
    cache_test_device(&server_config).await;
    cache_test_device(&client_config).await;
    let alias = "rtcp-reuse-target.devtests.org";
    add_rtcp_alias(alias, &server_config.id).await;

    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_named_key_fallback(&mut server);
    server.start().await.unwrap();
    let mut client = RTcp::new(
        client_config.id.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    enable_txt_bootstrap(&mut client);
    client.start().await.unwrap();

    let by_name = format!("{}:{}", alias, server_port);
    let first_handle = client.create_tunnel(Some(&by_name)).await.unwrap();
    first_handle.ping().await.unwrap();

    let client_tunnel_key = format!(
        "{}_{}",
        client_config.id.to_string(),
        server_config.id.to_string()
    );
    let server_tunnel_key = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_config.id.to_string()
    );
    let client_instance =
        wait_for_current_tunnel(&client.inner.tunnel_map, &client_tunnel_key, None)
            .await
            .instance_id();
    let server_instance =
        wait_for_current_tunnel(&server.inner.tunnel_map, &server_tunnel_key, None)
            .await
            .instance_id();

    let by_dev = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let second_handle = client.create_tunnel(Some(&by_dev)).await.unwrap();
    second_handle.ping().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(
        client
            .inner
            .tunnel_map
            .get_tunnel(&client_tunnel_key)
            .await
            .unwrap()
            .instance_id(),
        client_instance
    );
    assert_eq!(
        server
            .inner
            .tunnel_map
            .get_tunnel(&server_tunnel_key)
            .await
            .unwrap()
            .instance_id(),
        server_instance,
        "name/dev reuse must not create a second inbound connection"
    );
}

#[tokio::test]
async fn inbound_tunnel_outlives_handshake_deadline_and_releases_permit() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("handshake-lifetime-server");
    let (client_one_config, client_one_key) =
        test_device_config("handshake-lifetime-client-one");
    let (client_two_config, client_two_key) =
        test_device_config("handshake-lifetime-client-two");
    cache_test_device(&server_config).await;
    cache_test_device(&client_one_config).await;
    cache_test_device(&client_two_config).await;

    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let mut server_security = RtcpSecurityConfig::default();
    server_security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    server_security.inbound_admission.named_min_relation = RtcpNamedMinRelation::Any;
    server_security.limits.handshake_timeout_secs = 1;
    server_security.limits.max_pending_handshakes = 1;
    server.set_security_config(server_security).unwrap();
    server.start().await.unwrap();

    let mut client_one = RTcp::new(
        client_one_config.id.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_one_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    client_one.start().await.unwrap();
    let mut client_two = RTcp::new(
        client_two_config.id.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_two_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    client_two.start().await.unwrap();

    let server_stack_id = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let client_one_tunnel = tokio::time::timeout(
        Duration::from_secs(5),
        client_one.create_tunnel(Some(&server_stack_id)),
    )
    .await
    .expect("first RTCP handshake timed out")
    .expect("first RTCP handshake failed");
    let server_tunnel_key_one = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_one_config.id.to_string()
    );
    let server_tunnel_one =
        wait_for_current_tunnel(&server.inner.tunnel_map, &server_tunnel_key_one, None).await;

    // An established tunnel must release the pending-handshake permit
    // immediately instead of retaining it for the lifetime of run().
    tokio::time::timeout(
        Duration::from_secs(5),
        client_two.create_tunnel(Some(&server_stack_id)),
    )
    .await
    .expect("second RTCP handshake timed out while the first tunnel was established")
    .expect("established tunnel retained the only pending-handshake permit");
    let server_tunnel_key_two = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_two_config.id.to_string()
    );
    wait_for_current_tunnel(&server.inner.tunnel_map, &server_tunnel_key_two, None).await;

    tokio::time::sleep(Duration::from_millis(1200)).await;
    let current = server
        .inner
        .tunnel_map
        .get_tunnel(&server_tunnel_key_one)
        .await
        .expect("established inbound tunnel disappeared after handshake deadline");
    assert!(current.is_same_instance(&server_tunnel_one));
    assert!(!current.is_closed());
    current
        .ping_rtt(Duration::from_secs(2))
        .await
        .expect("inbound control read loop stopped after handshake deadline");

    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        client_one_tunnel
            .open_stream_with_timeout("handshake-lifetime.test:80", Duration::from_secs(60)),
    )
    .await
    .expect("open_stream timed out after handshake deadline")
    .expect("open_stream failed after handshake deadline");
    stream.write_all(b"still-alive").await.unwrap();
    let mut response = [0u8; 11];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"still-alive");
}

#[tokio::test]
async fn incomplete_first_packet_still_obeys_handshake_deadline() {
    let (server_config, server_key) = test_device_config("handshake-timeout-server");
    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id,
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let mut security = RtcpSecurityConfig::default();
    security.limits.handshake_timeout_secs = 1;
    server.set_security_config(security).unwrap();
    server.start().await.unwrap();

    let mut stalled = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(2), stalled.read(&mut byte))
        .await
        .expect("stalled first packet was not closed by handshake deadline")
    {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("server unexpectedly wrote {n} byte(s) to stalled handshake"),
    }
}

#[tokio::test]
async fn initial_packet_reads_are_bounded_and_release_handshake_permits() {
    let (server_config, server_key) = test_device_config("initial-read-limit-server");
    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id,
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let mut security = RtcpSecurityConfig::default();
    security.limits.max_pending_handshakes = 1;
    security.limits.handshake_timeout_secs = 2;
    server.set_security_config(security).unwrap();
    server.start().await.unwrap();

    // A connection that sends no data consumes the only permit before
    // the server starts reading its first package.
    let stalled = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    wait_for_available_handshake_permits(&server, 0).await;

    // Capacity exhaustion is handled in the accept loop: the next peer is
    // closed promptly instead of receiving another long-lived read task.
    let mut rejected = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    assert_connection_closed_within(&mut rejected, Duration::from_secs(1)).await;

    // EOF releases the permit.
    drop(stalled);
    wait_for_available_handshake_permits(&server, 1).await;

    // A partial length field is subject to the same bound.
    let mut partial = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    partial.write_all(&[0]).await.unwrap();
    wait_for_available_handshake_permits(&server, 0).await;
    let mut rejected_after_partial = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    assert_connection_closed_within(&mut rejected_after_partial, Duration::from_secs(1)).await;
    drop(partial);
    wait_for_available_handshake_permits(&server, 1).await;

    // A malformed first package releases its permit as soon as parsing
    // fails (length 1 is smaller than the RTCP control header).
    let mut malformed = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    wait_for_available_handshake_permits(&server, 0).await;
    malformed.write_all(&[0, 1]).await.unwrap();
    wait_for_available_handshake_permits(&server, 1).await;
    assert_connection_closed_within(&mut malformed, Duration::from_secs(1)).await;

    // Timeout also returns the permit, even with an incomplete length
    // field still pending.
    let mut timed_out = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    timed_out.write_all(&[0]).await.unwrap();
    wait_for_available_handshake_permits(&server, 0).await;
    assert_connection_closed_within(&mut timed_out, Duration::from_secs(3)).await;
    wait_for_available_handshake_permits(&server, 1).await;

    // HelloStream needs the permit only through first-packet
    // classification and releases it before stream delivery.
    let mut hello_stream = TcpStream::connect(("127.0.0.1", server_port))
        .await
        .unwrap();
    wait_for_available_handshake_permits(&server, 0).await;
    let mut hello_stream_package = vec![0, 0];
    hello_stream_package.extend_from_slice(b"0123456789abcdef0123456789abcdef");
    hello_stream.write_all(&hello_stream_package).await.unwrap();
    wait_for_available_handshake_permits(&server, 1).await;
}

#[tokio::test]
async fn authenticated_second_connection_is_rejected_while_first_is_live() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("replace-server");
    let (client_logical_did, client_dev_did, client_key, client_device_doc_jwt) =
        test_named_device_identity("replace-client");
    cache_test_device(&server_config).await;

    let server_port = unused_tcp_port();
    let client_one_port = unused_tcp_port();
    let client_two_port = unused_tcp_port();

    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_named_key_fallback(&mut server);
    server.start().await.unwrap();
    let mut client_one = RTcp::new(
        client_logical_did,
        format!("127.0.0.1:{}", client_one_port),
        Some(client_key),
        Some(client_device_doc_jwt),
        Arc::new(MockRTcpListener::new()),
    );
    client_one.start().await.unwrap();
    let mut client_two = RTcp::new(
        client_dev_did.clone(),
        format!("127.0.0.1:{}", client_two_port),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    client_two.start().await.unwrap();

    let server_stack_id = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let client_one_tunnel = client_one
        .create_tunnel(Some(&server_stack_id))
        .await
        .unwrap();
    let server_tunnel_key = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_dev_did.to_string()
    );
    let old_server_tunnel =
        wait_for_current_tunnel(&server.inner.tunnel_map, &server_tunnel_key, None).await;

    let second_error = match client_two.create_tunnel(Some(&server_stack_id)).await {
        Ok(_) => panic!("duplicate authenticated connection must be rejected"),
        Err(err) => err,
    };
    assert!(
        second_error
            .to_string()
            .contains("first accepted tunnel wins"),
        "unexpected duplicate error: {}",
        second_error
    );

    assert!(!old_server_tunnel.is_closed());
    old_server_tunnel
        .ping_rtt(Duration::from_secs(2))
        .await
        .expect("first accepted tunnel must remain usable");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        client_one_tunnel
            .open_stream_with_timeout("first-winner-echo.test:80", Duration::from_secs(60)),
    )
    .await
    .expect("first tunnel open timed out")
    .expect("first tunnel open failed");
    stream.write_all(b"first-winner-ok").await.unwrap();
    let mut response = [0u8; 15];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"first-winner-ok");

    // Give the rejected candidate time to execute cleanup. It must not
    // remove or close the first accepted instance.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        server
            .inner
            .tunnel_map
            .get_tunnel(&server_tunnel_key)
            .await
            .unwrap()
            .is_same_instance(&old_server_tunnel)
    );
}

#[tokio::test]
async fn concurrent_create_tunnel_calls_share_one_accepted_instance() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("single-flight-server");
    let (client_config, client_key) = test_device_config("single-flight-client");
    cache_test_device(&server_config).await;
    cache_test_device(&client_config).await;

    let admissions = Arc::new(AtomicUsize::new(0));
    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::counting(
            admissions.clone(),
            Duration::from_millis(150),
        )),
    );
    allow_anonymous(&mut server);
    server.start().await.unwrap();

    let mut client = RTcp::new(
        client_config.id.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut client);
    client.start().await.unwrap();

    let stack_id = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let inner = client.inner.clone();
        let stack_id = stack_id.clone();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let tunnel = inner
                .create_tunnel(Some(&stack_id))
                .await
                .map_err(|err| err.to_string())?;
            tunnel.ping().await.map_err(|err| err.to_string())
        }));
    }
    barrier.wait().await;
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    assert_eq!(
        admissions.load(Ordering::SeqCst),
        1,
        "single-flight must prevent a second RTCP handshake"
    );
    let client_key = format!(
        "{}_{}",
        client_config.id.to_string(),
        server_config.id.to_string()
    );
    let server_key = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_config.id.to_string()
    );
    assert_eq!(client.inner.tunnel_map.primary_len().await, 1);
    assert_eq!(server.inner.tunnel_map.primary_len().await, 1);
    assert!(
        client
            .inner
            .tunnel_map
            .get_tunnel(&client_key)
            .await
            .is_some()
    );
    assert!(
        server
            .inner
            .tunnel_map
            .get_tunnel(&server_key)
            .await
            .is_some()
    );
}

#[tokio::test]
async fn listener_rejection_does_not_replace_current_inbound_tunnel() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("reject-replace-server");
    let (client_logical_did, client_dev_did, client_key, client_device_doc_jwt) =
        test_named_device_identity("reject-replace-client");
    cache_test_device(&server_config).await;

    let admissions = Arc::new(AtomicUsize::new(0));
    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(RejectAfterFirstTunnelListener {
            admissions: admissions.clone(),
        }),
    );
    allow_named_key_fallback(&mut server);
    server.start().await.unwrap();

    let mut client_one = RTcp::new(
        client_logical_did,
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        Some(client_device_doc_jwt),
        Arc::new(MockRTcpListener::new()),
    );
    client_one.start().await.unwrap();
    let mut client_two = RTcp::new(
        client_dev_did.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    client_two.start().await.unwrap();

    let server_stack_id = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let _first_client_tunnel = client_one
        .create_tunnel(Some(&server_stack_id))
        .await
        .unwrap();
    let server_tunnel_key = format!(
        "{}_{}",
        server_config.id.to_string(),
        client_dev_did.to_string()
    );
    let original =
        wait_for_current_tunnel(&server.inner.tunnel_map, &server_tunnel_key, None).await;

    // create_tunnel must wait for the responder's final listener result,
    // not return Ok immediately after sending HelloAckConfirm.
    let rejection = match client_two.create_tunnel(Some(&server_stack_id)).await {
        Ok(_) => panic!("listener rejection must be returned to the initiator"),
        Err(err) => err,
    };
    assert!(
        rejection
            .to_string()
            .contains("test listener rejects replacement"),
        "unexpected listener rejection: {}",
        rejection
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while admissions.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("second listener admission was not observed");

    let current = server
        .inner
        .tunnel_map
        .get_tunnel(&server_tunnel_key)
        .await
        .unwrap();
    assert!(current.is_same_instance(&original));
    assert!(!original.is_closed());
    original
        .ping_rtt(Duration::from_secs(2))
        .await
        .expect("listener rejection must leave the old tunnel usable");
}

#[tokio::test]
async fn authority_negative_reconnect_never_calls_application_listener() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server_config, server_key) = test_device_config("negative-listener-server");
    let (client_logical_did, _client_dev_did, client_key, client_device_doc_jwt) =
        test_named_device_identity("negative-listener-client");
    cache_test_device(&server_config).await;

    let admissions = Arc::new(AtomicUsize::new(0));
    let server_port = unused_tcp_port();
    let mut server = RTcp::new(
        server_config.id.clone(),
        format!("127.0.0.1:{}", server_port),
        Some(server_key),
        None,
        Arc::new(MockRTcpListener::counting(
            admissions.clone(),
            Duration::ZERO,
        )),
    );
    // Without the RTCP Negative gate this setup deliberately permits the
    // unavailable LocalAndZone verification to fall back to KeyDid and
    // reach the listener, making the callback assertion meaningful.
    allow_named_key_fallback(&mut server);
    let rejected_revision =
        DocRevision::of(&EncodedDocument::Jwt(client_device_doc_jwt.clone()));
    server
        .inner
        .tunnel_map
        .force_authority_negative(
            &client_logical_did.to_string(),
            rejected_revision,
            "test authority Superseded",
        )
        .await;
    server.start().await.unwrap();

    let mut client = RTcp::new(
        client_logical_did.clone(),
        format!("127.0.0.1:{}", unused_tcp_port()),
        Some(client_key),
        Some(client_device_doc_jwt),
        Arc::new(MockRTcpListener::new()),
    );
    client.start().await.unwrap();

    let stack_id = format!("{}:{}", server_config.id.to_host_name(), server_port);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client.create_tunnel(Some(&stack_id)),
    )
    .await
    .expect("Negative reconnect did not fail within handshake budget");
    assert!(result.is_err(), "Negative reconnect must fail closed");
    assert_eq!(
        admissions.load(Ordering::SeqCst),
        0,
        "application listener must not observe an active Negative identity"
    );
    assert_eq!(server.inner.tunnel_map.primary_len().await, 0);
    assert_eq!(
        server
            .inner
            .tunnel_map
            .verified_identity_len(&client_logical_did.to_string())
            .await,
        0
    );
}

// Mock实现用于测试
struct MockRTcpListener {
    admissions: Option<Arc<AtomicUsize>>,
    admission_delay: Duration,
}

impl MockRTcpListener {
    fn new() -> Self {
        MockRTcpListener {
            admissions: None,
            admission_delay: Duration::ZERO,
        }
    }

    fn counting(admissions: Arc<AtomicUsize>, admission_delay: Duration) -> Self {
        MockRTcpListener {
            admissions: Some(admissions),
            admission_delay,
        }
    }
}

struct RejectAfterFirstTunnelListener {
    admissions: Arc<AtomicUsize>,
}

struct RelayRTcpListener {
    routes: HashMap<String, SocketAddr>,
}

impl RelayRTcpListener {
    fn new(routes: HashMap<String, SocketAddr>) -> Self {
        RelayRTcpListener { routes }
    }
}

struct TestRtcpTunnelBuilder {
    inner: Arc<RTcpInner>,
    create_count: Option<Arc<AtomicUsize>>,
}

#[async_trait::async_trait]
impl TunnelBuilder for TestRtcpTunnelBuilder {
    async fn create_tunnel(
        &self,
        tunnel_stack_id: Option<&str>,
    ) -> TunnelResult<Box<dyn TunnelBox>> {
        if let Some(create_count) = self.create_count.as_ref() {
            create_count.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.create_tunnel(tunnel_stack_id).await
    }
}

#[derive(Clone)]
struct FailingBootstrapTunnel {
    open_count: Arc<AtomicUsize>,
    opened: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl Tunnel for FailingBootstrapTunnel {
    async fn ping(&self) -> Result<(), std::io::Error> {
        Ok(())
    }

    async fn open_stream_by_dest_with_timeout(
        &self,
        _dest_port: u16,
        _dest_host: Option<String>,
        _connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        self.open_count.fetch_add(1, Ordering::SeqCst);
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "mock bootstrap stream refused",
        ))
    }

    async fn open_stream_with_timeout(
        &self,
        stream_id: &str,
        _connect_timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>, std::io::Error> {
        self.open_count.fetch_add(1, Ordering::SeqCst);
        self.opened.lock().unwrap().push(stream_id.to_string());
        Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "mock bootstrap stream refused",
        ))
    }

    async fn create_datagram_client_by_dest_with_timeout(
        &self,
        _dest_port: u16,
        _dest_host: Option<String>,
        _connect_timeout: Duration,
    ) -> Result<Box<dyn DatagramClientBox>, std::io::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "mock bootstrap datagram unsupported",
        ))
    }

    async fn create_datagram_client_with_timeout(
        &self,
        _session_id: &str,
        _connect_timeout: Duration,
    ) -> Result<Box<dyn DatagramClientBox>, std::io::Error> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "mock bootstrap datagram unsupported",
        ))
    }
}

#[derive(Default)]
struct FailingBootstrapTunnelBuilder {
    create_count: Arc<AtomicUsize>,
    open_count: Arc<AtomicUsize>,
    opened: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl TunnelBuilder for FailingBootstrapTunnelBuilder {
    async fn create_tunnel(
        &self,
        tunnel_stack_id: Option<&str>,
    ) -> TunnelResult<Box<dyn TunnelBox>> {
        self.create_count.fetch_add(1, Ordering::SeqCst);
        self.opened
            .lock()
            .unwrap()
            .push(format!("tunnel:{}", tunnel_stack_id.unwrap_or_default()));
        Ok(Box::new(FailingBootstrapTunnel {
            open_count: self.open_count.clone(),
            opened: self.opened.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl RTcpListener for MockRTcpListener {
    async fn on_new_tunnel(
        &self,
        _endpoint: TunnelEndpoint,
        _source_addr: SocketAddr,
        _source_device_info: Option<RTcpSourceDeviceInfo>,
    ) -> TunnelResult<()> {
        if let Some(admissions) = self.admissions.as_ref() {
            admissions.fetch_add(1, Ordering::SeqCst);
        }
        if !self.admission_delay.is_zero() {
            tokio::time::sleep(self.admission_delay).await;
        }
        Ok(())
    }

    async fn on_new_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _dest_host: Option<String>,
        _dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        tokio::spawn(async move {
            loop {
                let mut buf = [0u8; 1024];
                match stream.read(&mut buf).await {
                    Ok(n) => {
                        if n == 0 {
                            break;
                        }
                        if let Err(e) = stream.write_all(&buf[0..n]).await {
                            error!("write error: {}", e);
                            break;
                        }
                    }
                    Err(e) => {
                        error!("read error: {}", e);
                        break;
                    }
                }
            }
        });
        Ok(())
    }

    async fn on_new_datagram(
        &self,
        stream: Box<dyn AsyncStream>,
        _dest_host: Option<String>,
        _dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        let datagram_stream = AsyncStreamWithDatagram::new(stream);
        let mut buf = [0u8; 1024];
        loop {
            let len = datagram_stream.recv_datagram(&mut buf).await.unwrap();
            datagram_stream.send_datagram(&buf[..len]).await.unwrap();
        }
    }
}

#[async_trait::async_trait]
impl RTcpListener for RejectAfterFirstTunnelListener {
    async fn on_new_tunnel(
        &self,
        _endpoint: TunnelEndpoint,
        _source_addr: SocketAddr,
        _source_device_info: Option<RTcpSourceDeviceInfo>,
    ) -> TunnelResult<()> {
        let admission = self.admissions.fetch_add(1, Ordering::SeqCst);
        if admission == 0 {
            Ok(())
        } else {
            Err(TunnelError::ReasonError(
                "test listener rejects replacement".to_string(),
            ))
        }
    }

    async fn on_new_stream(
        &self,
        _stream: Box<dyn AsyncStream>,
        _dest_host: Option<String>,
        _dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        Err(TunnelError::ReasonError(
            "test listener does not accept streams".to_string(),
        ))
    }

    async fn on_new_datagram(
        &self,
        _stream: Box<dyn AsyncStream>,
        _dest_host: Option<String>,
        _dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        Err(TunnelError::ReasonError(
            "test listener does not accept datagrams".to_string(),
        ))
    }
}

#[async_trait::async_trait]
impl RTcpListener for RelayRTcpListener {
    async fn on_new_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        dest_host: Option<String>,
        dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        let dest_host = dest_host.ok_or_else(|| {
            TunnelError::ReasonError("relay listener requires dest_host".to_string())
        })?;
        let target_addr = self.routes.get(&dest_host).copied();
        tokio::spawn(async move {
            let mut stream = stream;
            let target_addr = match target_addr {
                Some(addr) => addr,
                None => {
                    let dest_ip = match resolve_ip(dest_host.as_str()).await {
                        Ok(ip) => ip,
                        Err(e) => {
                            error!("relay listener resolve {} failed: {}", dest_host, e);
                            return;
                        }
                    };
                    SocketAddr::new(dest_ip, dest_port)
                }
            };
            let mut upstream = match TcpStream::connect(target_addr).await {
                Ok(stream) => stream,
                Err(e) => {
                    error!(
                        "relay listener connect {} via {} failed: {}",
                        dest_host, target_addr, e
                    );
                    return;
                }
            };
            if let Err(e) = copy_bidirectional(&mut stream, &mut upstream).await {
                error!("relay listener forward failed: {}", e);
            }
        });
        Ok(())
    }

    async fn on_new_datagram(
        &self,
        _stream: Box<dyn AsyncStream>,
        _dest_host: Option<String>,
        _dest_port: u16,
        _endpoint: TunnelEndpoint,
        _remote_addr: SocketAddr,
        _local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        Err(TunnelError::ReasonError(
            "relay listener does not support datagram in this test".to_string(),
        ))
    }
}

#[tokio::test]
async fn test_rtcp_err() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id1 = device_config.id.clone();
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

    let mut rtcp1 = RTcp::new(
        device_config.id,
        "127.0.0.1:19023".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    rtcp1.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test2", serde_json::from_value(jwk).unwrap());
    let id2 = device_config.id.clone();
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

    let mut rtcp2 = RTcp::new(
        device_config.id,
        "127.0.0.1:19024".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    rtcp2.start().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Historically this test first created a tunnel, dropped rtcp2,
    // and then called create_tunnel again expecting it to fail. That
    // worked by accident: the original (§14.1) code's Hello was one-
    // way, so `drop(rtcp2)` could race ahead of rtcp2 processing
    // Hello; no tunnel entry survived on rtcp2 and the peer's TCP
    // reset let rtcp1's stale tunnel get evicted within the 2s wait.
    //
    // The v4 key-confirmation handshake is synchronous -- the
    // initiator only returns from create_tunnel after the AEAD
    // challenge-response completes. That removes the race and, with
    // it, the cheap way to force rtcp1's cached tunnel to clear.
    // Since the cached-reuse path is already covered elsewhere, we
    // restrict this test to its core assertion: create_tunnel to a
    // target whose RTCP listener is gone must fail.
    drop(rtcp2);
    tokio::time::sleep(Duration::from_secs(1)).await;
    {
        let ret = rtcp1
            .create_tunnel(Some(format!("{}:19024", id2.to_host_name()).as_str()))
            .await;
        assert!(ret.is_err());
    }
}

#[tokio::test]
async fn test_rtcp_ping() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test1", serde_json::from_value(jwk).unwrap());
    let _id1 = device_config.id.clone();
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

    let mut rtcp1 = RTcp::new(
        device_config.id,
        "127.0.0.1:19033".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp1);
    rtcp1.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test2", serde_json::from_value(jwk).unwrap());
    let id2 = device_config.id.clone();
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

    let mut rtcp2 = RTcp::new(
        device_config.id,
        "127.0.0.1:19034".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp2);
    rtcp2.start().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    for _ in 0..10 {
        let tunnel = rtcp1
            .create_tunnel(Some(format!("{}:19034", id2.to_host_name()).as_str()))
            .await
            .unwrap();
        let ret = tunnel.ping().await;
        assert!(ret.is_ok());
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
}

// Brings up two RTCP stacks, probes the URL `rtcp://<id2>:19064`, and
// verifies the prober returns a measured RTT via the new ping_rtt
// path. Then re-probes and asserts the second call hits the existing
// tunnel (source = ExistingTunnel).
#[tokio::test]
async fn test_rtcp_probe_url_measures_rtt_and_reuses_tunnel() {
    use crate::tunnel_url_status::TunnelProbeOptions;

    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("probe1", serde_json::from_value(jwk).unwrap());
    let _id1 = device_config.id.clone();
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

    let mut rtcp1 = RTcp::new(
        device_config.id,
        "127.0.0.1:19063".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp1);
    rtcp1.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("probe2", serde_json::from_value(jwk).unwrap());
    let id2 = device_config.id.clone();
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

    let mut rtcp2 = RTcp::new(
        device_config.id,
        "127.0.0.1:19064".to_string(),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp2);
    rtcp2.start().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    let url = Url::parse(format!("rtcp://{}:19064/", id2.to_host_name()).as_str()).unwrap();

    let opts = TunnelProbeOptions::default();
    let s1 = rtcp1.probe_url(&url, &opts).await.unwrap();
    assert_eq!(
        s1.state,
        crate::tunnel_url_status::TunnelUrlState::Reachable,
        "first probe should be reachable, got {:?} reason={:?}",
        s1.state,
        s1.failure_reason,
    );
    assert!(s1.rtt_ms.is_some(), "rtt must be measured");
    assert!(s1.runtime_tunnel_key.is_some());

    let s2 = rtcp1.probe_url(&url, &opts).await.unwrap();
    assert_eq!(
        s2.source,
        crate::tunnel_url_status::TunnelUrlStatusSource::ExistingTunnel,
        "second probe should reuse existing tunnel"
    );
    assert!(s2.rtt_ms.is_some());

    tokio::time::sleep(Duration::from_millis(200)).await;
}

#[tokio::test]
async fn test_rtcp_tunnel_accepts_device_doc_jwt_for_unknown_source() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (server_signing_key, server_pkcs8_bytes) = generate_ed25519_key();
    let server_jwk = encode_ed25519_sk_to_pk_jwk(&server_signing_key);
    let server_device_config =
        DeviceDocument::new_by_jwk("server", serde_json::from_value(server_jwk).unwrap());
    let server_id = server_device_config.id.clone();

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_did = owner_config.id.clone();
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    let (client_signing_key, client_pkcs8_bytes) = generate_ed25519_key();
    let client_jwk = encode_ed25519_sk_to_pk_jwk(&client_signing_key);
    let mut client_device_config =
        DeviceDocument::new_by_jwk("client", serde_json::from_value(client_jwk).unwrap());
    client_device_config.owner = owner_did.clone();
    let client_id = client_device_config.id.clone();
    let client_device_doc_jwt = match client_device_config
        .encode(Some(&owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    let client_inner = RTcpInner::new(
        client_id.clone(),
        "127.0.0.1:19063".to_string(),
        Some(client_pkcs8_bytes),
        Some(client_device_doc_jwt.clone()),
        Arc::new(MockRTcpListener::new()),
    );
    let mut server_inner = RTcpInner::new(
        server_id,
        "127.0.0.1:19064".to_string(),
        Some(server_pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    server_inner.security.inbound_admission.named_min_relation = RtcpNamedMinRelation::Any;

    let state = client_inner
        .generate_tunnel_token(server_device_config.id.to_string())
        .await
        .unwrap();
    let hello_body = RTcpHelloBody {
        from_id: client_id.to_string(),
        to_id: server_device_config.id.to_string(),
        my_port: 19063,
        tunnel_token: Some(state.token.clone()),
        device_doc_jwt: Some(client_device_doc_jwt),
    };
    let (parsed_from, candidate_key, candidate_document) =
        server_inner.parse_source_candidate(&hello_body).unwrap();
    assert_eq!(parsed_from, client_id);
    assert_eq!(
        canonical_dev_did_from_ed25519_pk(&candidate_key),
        client_id.clone()
    );
    assert_eq!(
        candidate_document.unwrap().owner,
        owner_did,
        "parse-only admission must preserve the claimed owner for later trusted verification"
    );
    // server_inner is exercised here just to make sure the test
    // device boots without the long-term X25519 key (v2 dropped it).
    assert!(server_inner.this_device_ed25519_sk.is_some());

    RTcpInner::verify_hello_token(
        &state.token,
        &DecodingKey::from_ed_der(&candidate_key),
        Some(client_id.to_raw_host_name().as_str()),
    )
    .unwrap();
}

#[tokio::test]
async fn test_rtcp_logical_from_requires_and_caches_device_doc_jwt() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config =
        DeviceDocument::new_by_jwk("owner", serde_json::from_value(owner_jwk).unwrap());
    let owner_did = owner_config.id.clone();
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);

    // 设备文档的 id 是逻辑名字(非 did:dev),default key 是设备自身的 key。
    // method 用 "test" 保证 LocalAndZone 无可信材料可用。本测试锁定 D3:
    // 缺文档直接拒绝，携带自签声明也不能进入任何 self-declared/observed fallback。
    let (client_signing_key, _client_pkcs8_bytes) = generate_ed25519_key();
    let client_jwk = encode_ed25519_sk_to_pk_jwk(&client_signing_key);
    let mut client_device_config =
        DeviceDocument::new_by_jwk("client", serde_json::from_value(client_jwk).unwrap());
    let client_dev_did = client_device_config.id.clone();
    let client_logical_did = DID::new("test", "rtcp-logical-client");
    client_device_config.id = client_logical_did.clone();
    client_device_config.owner = owner_did.clone();
    let client_device_doc_jwt = match client_device_config
        .encode(Some(&owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };
    let mut server_inner = RTcpInner::new(
        DID::new("dev", "logical-admission-server"),
        "127.0.0.1:19066".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    server_inner.security.inbound_admission.named_min_relation = RtcpNamedMinRelation::Any;

    // 逻辑名字不带 device_doc_jwt 必须被拒绝。
    let hello_body_without_jwt = RTcpHelloBody {
        from_id: client_logical_did.to_string(),
        to_id: "did:web:server.devtests.org".to_string(),
        my_port: 19065,
        tunnel_token: Some("unused".to_string()),
        device_doc_jwt: None,
    };
    let err = match server_inner.parse_source_candidate(&hello_body_without_jwt) {
        Ok(_) => panic!("logical from without device_doc_jwt must be rejected"),
        Err(e) => e,
    };
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("device_doc_jwt is required"),
        "unexpected error: {}",
        err
    );

    // 带 device_doc_jwt 时只允许 parse-only 得到候选 key；固定的
    // LocalAndZone 准入验证没有可信材料，因此 fail closed，不写观察缓存。
    let hello_body = RTcpHelloBody {
        from_id: client_logical_did.to_string(),
        to_id: "did:web:server.devtests.org".to_string(),
        my_port: 19065,
        tunnel_token: Some("unused".to_string()),
        device_doc_jwt: Some(client_device_doc_jwt.clone()),
    };
    let (parsed_from, candidate_key, candidate_document) =
        server_inner.parse_source_candidate(&hello_body).unwrap();
    assert_eq!(parsed_from, client_logical_did);
    assert_eq!(
        canonical_dev_did_from_ed25519_pk(&candidate_key),
        client_dev_did
    );
    let err = match server_inner
        .resolve_source_device_info(
            &hello_body,
            &parsed_from,
            candidate_key,
            candidate_document.as_ref(),
        )
        .await
    {
        Ok(_) => panic!("self-declared document must not be accepted"),
        Err(err) => err,
    };
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );

    assert!(
        resolve_did(&client_logical_did, None).await.is_err(),
        "self-declared input must not become a trusted cache entry"
    );
}

// 统计来源调用次数的权威来源(永远回答 missing)。
struct CountingAuthority {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Source for CountingAuthority {
    fn id(&self) -> String {
        "rtcp-counting-authority".to_string()
    }

    async fn get_document(
        &self,
        did: &DID,
        doc_type: &DidDocType,
        revision: &Revision,
        _opts: &ResolveOpts,
    ) -> SourceAnswer {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let sref = SourceRef::provider(self.id(), SourceTier::Authority);
        SourceAnswer::new(sref).with_publish_info(
            PublishInfo::new(did.clone(), doc_type.clone(), revision.clone())
                .with_status(&DocumentStatus::Missing, None, None),
        )
    }
}

// TODO D3 零网络断言:入站 hello 的 device_doc_jwt 验证使用 not_allow_request,
// 即使该 method 注册了 authority(以及 owner 递归)也不得发出任何来源请求。
#[tokio::test]
async fn inbound_hello_verification_never_queries_sources() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let calls = Arc::new(AtomicUsize::new(0));
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        "rtcpzeronet",
        Arc::new(CountingAuthority {
            calls: calls.clone(),
        }),
    );

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_did = DID::new("rtcpzeronet", "owner");
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let _owner_doc = OwnerDocument::new(
        owner_did.clone(),
        "owner".to_string(),
        "owner@zeronet".to_string(),
        serde_json::from_value(owner_jwk).unwrap(),
    );
    let (device_signing_key, _) = generate_ed25519_key();
    let device_jwk = encode_ed25519_sk_to_pk_jwk(&device_signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("dev1", serde_json::from_value(device_jwk).unwrap());
    let device_did = DID::new("rtcpzeronet", "dev1.owner");
    device_config.id = device_did.clone();
    device_config.owner = owner_did.clone();
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    let mut inner = RTcpInner::new(
        DID::new("dev", "zero-network-server"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.security.inbound_admission.named_min_relation = RtcpNamedMinRelation::Any;
    let hello_body = RTcpHelloBody {
        from_id: device_did.to_string(),
        to_id: "did:dev:zero-network-server".to_string(),
        my_port: 19070,
        tunnel_token: Some("unused".to_string()),
        device_doc_jwt: Some(device_doc_jwt),
    };
    let (parsed_from, candidate_key, candidate_document) =
        inner.parse_source_candidate(&hello_body).unwrap();
    let outcome = inner
        .resolve_source_device_info(
            &hello_body,
            &parsed_from,
            candidate_key,
            candidate_document.as_ref(),
        )
        .await;
    // 没有本地材料:要么按策略拒绝,要么只以 KeyDid 准入;绝不能联网补材料。
    if let Ok(admitted) = outcome {
        assert_eq!(admitted.identity_trust, RtcpIdentityTrust::KeyDid);
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "inbound verification must not query any source"
    );
}

// 测试用权威来源:按 (did, doc_type) 返回预注册的文档本体(当前发布版本)、
// 负状态与 owner 绑定;offline 置位后所有查询报传输错误,模拟权威源断网。
// 支持 current / exact / closest 三种查询(单版本)。
struct TestAuthorityProvider {
    docs: Vec<(DID, String, EncodedDocument)>,
    negatives: Vec<(DID, String, DocumentStatus)>,
    owner_bindings: Vec<(DID, DID)>,
    offline: Arc<AtomicBool>,
}

#[async_trait]
impl Source for TestAuthorityProvider {
    fn id(&self) -> String {
        "rtcp-test-authority".to_string()
    }

    fn supports_publish_info(&self) -> bool {
        true
    }

    async fn get_document(
        &self,
        did: &DID,
        doc_type: &DidDocType,
        revision: &Revision,
        _opts: &ResolveOpts,
    ) -> SourceAnswer {
        let sref = SourceRef::provider(self.id(), SourceTier::Authority);
        if self.offline.load(Ordering::SeqCst) {
            return SourceAnswer::failure(sref, "authority offline (test)");
        }
        let mut info = PublishInfo::new(did.clone(), doc_type.clone(), revision.clone())
            .with_source(self.id());
        info.owner_binding = self
            .owner_bindings
            .iter()
            .find(|(d, _)| d == did)
            .map(|(_, owner)| owner.clone());
        if let Some((_, _, status)) = self
            .negatives
            .iter()
            .find(|(d, t, _)| d == did && t == doc_type.as_str())
        {
            return SourceAnswer::new(sref)
                .with_publish_info(info.with_status(status, None, None));
        }
        let Some((_, _, doc)) = self
            .docs
            .iter()
            .find(|(d, t, _)| d == did && t == doc_type.as_str())
        else {
            return SourceAnswer::new(sref)
                .with_publish_info(info.with_status(&DocumentStatus::Missing, None, None));
        };
        let doc_revision = DocRevision::of(doc).expect("test documents carry iat");
        info = info.with_status(&DocumentStatus::Active, None, None);
        info.latest_iat = Some(doc_revision.iat);
        match revision {
            Revision::Current => {
                info = info.with_record(PublishRecord::published(
                    doc_revision.iat,
                    &doc_revision.hash,
                    true,
                ));
                SourceAnswer::new(sref)
                    .with_body(doc.clone(), Carrier::Inline)
                    .with_publish_info(info)
            }
            Revision::Exact { iat, .. } => {
                if *iat == doc_revision.iat {
                    info = info.with_record(PublishRecord::published(
                        doc_revision.iat,
                        &doc_revision.hash,
                        true,
                    ));
                    SourceAnswer::new(sref)
                        .with_body(doc.clone(), Carrier::Inline)
                        .with_publish_info(info)
                } else {
                    info.records.push(PublishRecord::not_published(*iat));
                    SourceAnswer::new(sref).with_publish_info(info)
                }
            }
            Revision::Closest { before_iat } => {
                if doc_revision.iat < *before_iat {
                    info = info.with_record(PublishRecord::published(
                        doc_revision.iat,
                        &doc_revision.hash,
                        true,
                    ));
                    info.boundary = Some(Boundary {
                        query_iat: *before_iat,
                        selected: Some(doc_revision),
                        confirmed: true,
                    });
                    SourceAnswer::new(sref)
                        .with_body(doc.clone(), Carrier::Inline)
                        .with_publish_info(info)
                } else {
                    info.boundary = Some(Boundary {
                        query_iat: *before_iat,
                        selected: None,
                        confirmed: true,
                    });
                    SourceAnswer::new(sref).with_publish_info(info)
                }
            }
        }
    }
}

fn test_handshake_zone_document(did: &DID) -> (EncodedDocument, DID) {
    let (gateway, _) = test_device_config("fallback-gateway");
    let gateway_did = gateway.id.clone();
    let mut zone = ZoneDocument::new(
        did.clone(),
        gateway_did.clone(),
        gateway.get_default_key().unwrap(),
    );
    zone.oods = vec!["gateway".parse().unwrap()];
    zone.devices.insert("gateway".to_string(), gateway);
    (
        EncodedDocument::JsonLd(serde_json::to_value(zone).unwrap()),
        gateway_did,
    )
}

#[tokio::test]
async fn handshake_document_missing_device_uses_zone_gateway() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let remote_did = DID::new("rtcpmissingdevice", "zone-only");
    let (zone_document, gateway_did) = test_handshake_zone_document(&remote_did);
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        &remote_did.method,
        Arc::new(TestAuthorityProvider {
            docs: vec![(remote_did.clone(), "zone".to_string(), zone_document)],
            negatives: vec![(
                remote_did.clone(),
                "device".to_string(),
                DocumentStatus::Missing,
            )],
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let inner = RTcpInner::new(
        DID::new("dev", "missing-device-client"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );

    let identity = inner
        .resolve_handshake_identity(&remote_did)
        .await
        .expect("a missing device document must allow the published zone gateway");
    assert_eq!(identity.semantic_did, remote_did);
    assert_eq!(identity.canonical_dev_did, gateway_did);
    assert_eq!(identity.trust, RtcpIdentityTrust::MethodAuthorityCurrent);
    assert_eq!(
        identity.address_resolution.options.target_kind(),
        ResolveIpTargetKind::Zone
    );
}

#[test]
fn rtcp_port_comes_from_device_or_zone_gateway_document() {
    let (mut device, _) = test_device_config("port-device");
    assert_eq!(
        RTcpInner::rtcp_port_from_resolved_document(&ResolvedHandshakeDocument::Device(
            device.clone()
        )),
        None
    );
    device.rtcp_port = Some(2991);
    assert_eq!(
        RTcpInner::rtcp_port_from_resolved_document(&ResolvedHandshakeDocument::Device(
            device.clone()
        )),
        Some(2991)
    );

    let zone_did = DID::new("rtcpzoneport", "zone");
    let (EncodedDocument::JsonLd(zone_value), _) = test_handshake_zone_document(&zone_did)
    else {
        panic!("test zone document is JSON");
    };
    let mut zone: ZoneDocument = serde_json::from_value(zone_value).unwrap();
    assert_eq!(
        RTcpInner::rtcp_port_from_resolved_document(&ResolvedHandshakeDocument::Zone(
            zone.clone()
        )),
        None
    );
    zone.devices.get_mut("gateway").unwrap().rtcp_port = Some(2981);
    assert_eq!(
        RTcpInner::rtcp_port_from_resolved_document(&ResolvedHandshakeDocument::Zone(zone)),
        Some(2981)
    );
}

// P1-1 + relay completion: without an explicit port the tunnel uses the
// peer's published rtcp_port, and `rtcp://<relay>/` relays to exactly that
// remote endpoint.
#[tokio::test]
async fn relay_bootstrap_without_target_uses_remote_rtcp_port() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let client = GLOBAL_NAME_CLIENT.get().unwrap();
    let remote_did = DID::new("rtcprelayport", "gw.zone.example");
    client.set_method_authority(
        &remote_did.method,
        Arc::new(TestAuthorityProvider {
            docs: Vec::new(),
            negatives: Vec::new(),
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(true)),
        }),
    );
    let (mut device, _) = test_device_config("relay-port-gw");
    device.id = remote_did.clone();
    device.rtcp_port = Some(2999);
    client.lock_document(
        remote_did.clone(),
        DidDocType::Device,
        EncodedDocument::JsonLd(serde_json::to_value(&device).unwrap()),
        name_client::LockOptions::default(),
    );

    let builder = Arc::new(FailingBootstrapTunnelBuilder::default());
    let tunnel_manager = TunnelManager::new();
    tunnel_manager.register_tunnel_builder("rtcp", builder.clone());
    let mut inner = RTcpInner::new(
        DID::new("dev", "relay-port-client"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.tunnel_manager = Some(tunnel_manager);
    let inner = Arc::new(inner);
    let relay = Url::parse("rtcp://relay.zone.example/").unwrap();
    let remote_host = remote_did.to_host_name();

    for (port, expected) in [(None, 2999), (Some(2981), 2981)] {
        builder.opened.lock().unwrap().clear();
        let stack_id = build_rtcp_nested_remote_stack_id(&relay, &remote_host, port);
        assert!(inner.create_tunnel(Some(&stack_id)).await.is_err());
        assert_eq!(
            *builder.opened.lock().unwrap(),
            vec![
                "tunnel:relay.zone.example".to_string(),
                format!("/{}:{}", remote_host, expected)
            ]
        );
    }
}

// P1-2: a peer without device_doc_jwt is bound by the anonymous policy.
#[tokio::test]
async fn bare_dev_peer_obeys_anonymous_policy() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (peer, _) = test_device_config("bare-dev-peer");
    let hello_body = RTcpHelloBody {
        from_id: peer.id.to_string(),
        to_id: "did:dev:bare-dev-server".to_string(),
        my_port: 19071,
        tunnel_token: Some("unused".to_string()),
        device_doc_jwt: None,
    };
    let mut inner = RTcpInner::new(
        DID::new("dev", "bare-dev-server"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    let (from_did, key, document) = inner.parse_source_candidate(&hello_body).unwrap();
    assert!(document.is_none());
    let err = match inner
        .resolve_source_device_info(&hello_body, &from_did, key, None)
        .await
    {
        Ok(_) => panic!("a bare did:dev peer must be rejected by the default policy"),
        Err(err) => err,
    };
    assert!(matches!(err, TunnelError::DocumentError(_)), "{err:?}");

    inner.security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    let admitted = inner
        .resolve_source_device_info(&hello_body, &from_did, key, None)
        .await
        .expect("anonymous: allow admits the key identity");
    assert_eq!(admitted.identity_trust, RtcpIdentityTrust::KeyDid);
    assert_eq!(admitted.source_device_id, peer.id.to_string());
    assert_eq!(admitted.zone_relation, ResolveIpZoneRelation::Unknown);
    assert!(admitted.source_device_info.is_none());
}

// P1-3: under known_owner the inbound hello never fetches documents. A
// foreign device whose documents are not in the local name-client cache is
// rejected (anonymous: reject); once any local resolution has verified the
// same device document, the hello is admitted with an owner and a zone
// relation computed against this node's own owner/zone anchors.
#[tokio::test]
async fn known_owner_admits_foreign_device_only_from_local_cache() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_did = DID::new("rtcpxzone", "bob");
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let owner_doc = OwnerDocument::new(
        owner_did.clone(),
        "bob".to_string(),
        "bob@rtcpxzone".to_string(),
        serde_json::from_value(owner_jwk).unwrap(),
    );
    let (device_signing_key, _) = generate_ed25519_key();
    let device_jwk = encode_ed25519_sk_to_pk_jwk(&device_signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("ood1", serde_json::from_value(device_jwk).unwrap());
    let device_did = DID::new("rtcpxzone", "ood1.bob");
    let bob_zone = DID::new("rtcpxzone", "bob.zone");
    device_config.id = device_did.clone();
    device_config.owner = owner_did.clone();
    device_config.zone_did = Some(bob_zone.clone());
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        "rtcpxzone",
        Arc::new(TestAuthorityProvider {
            docs: vec![
                (
                    owner_did.clone(),
                    "owner".to_string(),
                    owner_doc.encode(Some(&owner_private_key)).unwrap(),
                ),
                (
                    device_did.clone(),
                    "device".to_string(),
                    EncodedDocument::Jwt(device_doc_jwt.clone()),
                ),
            ],
            negatives: Vec::new(),
            owner_bindings: vec![(device_did.clone(), owner_did.clone())],
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );

    let mut inner = RTcpInner::new(
        DID::new("dev", "alice-gateway"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner.security.inbound_admission.named_min_relation = RtcpNamedMinRelation::KnownOwner;
    inner.this_owner_did = Some(DID::new("rtcpxzone", "alice"));
    inner.this_zone_did = Some(DID::new("rtcpxzone", "alice.zone"));
    let hello_body = RTcpHelloBody {
        from_id: device_did.to_string(),
        to_id: "did:dev:alice-gateway".to_string(),
        my_port: 19072,
        tunnel_token: Some("unused".to_string()),
        device_doc_jwt: Some(device_doc_jwt.clone()),
    };
    let (from_did, key, document) = inner.parse_source_candidate(&hello_body).unwrap();

    let cold = inner
        .resolve_source_device_info(&hello_body, &from_did, key, document.as_ref())
        .await;
    assert!(
        matches!(cold, Err(TunnelError::DocumentError(_))),
        "an uncached foreign device must not be admitted under anonymous: reject"
    );
    inner.security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    let cold_key_only = inner
        .resolve_source_device_info(&hello_body, &from_did, key, document.as_ref())
        .await
        .expect("an uncached document is 'unavailable', not a definite rejection");
    assert_eq!(cold_key_only.identity_trust, RtcpIdentityTrust::KeyDid);
    assert!(cold_key_only.source_device_info.is_none());
    inner.security.inbound_admission.anonymous = RtcpAnonymousAdmission::Reject;

    resolve_did(&device_did, Some(DidDocType::Device))
        .await
        .expect("a local service resolving the device warms the shared cache");

    let admitted = inner
        .resolve_source_device_info(&hello_body, &from_did, key, document.as_ref())
        .await
        .expect("the cached, owner-verified document admits the foreign device");
    assert_ne!(admitted.identity_trust, RtcpIdentityTrust::KeyDid);
    assert_eq!(admitted.source_device_id, device_did.to_string());
    assert_eq!(admitted.zone_relation, ResolveIpZoneRelation::CrossZone);
    let info = admitted.source_device_info.unwrap();
    assert_eq!(info.owner, Some(owner_did.to_string()));
    assert_eq!(info.zone_did, Some(bob_zone.to_string()));

    // A foreign owner may claim our zone_did; only owner + zone together
    // make a peer same-Zone.
    inner.this_zone_did = Some(bob_zone.clone());
    let claimed = inner
        .resolve_source_device_info(&hello_body, &from_did, key, document.as_ref())
        .await
        .unwrap();
    assert_eq!(claimed.zone_relation, ResolveIpZoneRelation::CrossZone);
    inner.this_owner_did = Some(owner_did.clone());
    let same_zone = inner
        .resolve_source_device_info(&hello_body, &from_did, key, document.as_ref())
        .await
        .unwrap();
    assert_eq!(same_zone.zone_relation, ResolveIpZoneRelation::SameZone);
}

async fn start_dev_rtcp(name: &str, security: Option<RtcpSecurityConfig>) -> (RTcp, DID, u16) {
    let (device, pkcs8) = test_device_config(name);
    cache_test_device(&device).await;
    let port = unused_tcp_port();
    let id = device.id.clone();
    let mut rtcp = RTcp::new(
        device.id,
        format!("127.0.0.1:{}", port),
        Some(pkcs8),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    if let Some(security) = security {
        rtcp.set_security_config(security).unwrap();
    }
    rtcp.start().await.unwrap();
    (rtcp, id, port)
}

// V-6: with default admission a peer that presents no device document
// cannot open a tunnel.
#[tokio::test]
async fn bare_dev_client_is_rejected_by_default_admission() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (server, server_id, server_port) = start_dev_rtcp("v6-server", None).await;
    let (client, _, _) = start_dev_rtcp("v6-client", None).await;
    let target = format!("{}:{}", server_id.to_host_name(), server_port);
    assert!(client.create_tunnel(Some(&target)).await.is_err());
    assert_eq!(server.inner.tunnel_map.primary_len().await, 0);
}

async fn wait_primary_len(rtcp: &RTcp, expected: usize, within: Duration) -> bool {
    tokio::time::timeout(within, async {
        while rtcp.inner.tunnel_map.primary_len().await != expected {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

// P1-5: an initiator tunnel without stream use or explicit pings is closed
// after idle_timeout and removed on both ends; keep-tunnel style probes
// keep it.
#[tokio::test]
async fn initiator_tunnel_idles_out_unless_probed() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let mut server_security = RtcpSecurityConfig::default();
    server_security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    let (server, server_id, server_port) =
        start_dev_rtcp("idle-server", Some(server_security)).await;
    let mut client_security = RtcpSecurityConfig::default();
    client_security.liveness.idle_probe_secs = 1;
    client_security.liveness.pong_timeout_secs = 1;
    client_security.liveness.idle_timeout_secs = 1;
    let (client, _, _) = start_dev_rtcp("idle-client", Some(client_security)).await;
    let target = format!("{}:{}", server_id.to_host_name(), server_port);

    client.create_tunnel(Some(&target)).await.unwrap();
    assert!(wait_primary_len(&server, 1, Duration::from_secs(2)).await);
    assert_eq!(client.inner.tunnel_map.primary_len().await, 1);
    assert!(
        wait_primary_len(&client, 0, Duration::from_secs(4)).await,
        "idle initiator tunnel must close"
    );
    assert!(
        wait_primary_len(&server, 0, Duration::from_secs(4)).await,
        "responder must drop the tunnel once the initiator closes it"
    );

    client.create_tunnel(Some(&target)).await.unwrap();
    let url = Url::parse(&format!("rtcp://{}/", target)).unwrap();
    for _ in 0..8 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let status = client
            .probe_url(&url, &TunnelProbeOptions::default())
            .await
            .unwrap();
        assert_eq!(status.source, TunnelUrlStatusSource::ExistingTunnel);
    }
    assert_eq!(client.inner.tunnel_map.primary_len().await, 1);
}

// P1-5: a tunnel whose peer stops answering is closed by the passive probe.
#[tokio::test]
async fn silent_peer_is_closed_by_liveness_probe() {
    let mut security = RtcpSecurityConfig::default();
    security.liveness.idle_probe_secs = 1;
    security.liveness.pong_timeout_secs = 1;
    let (bearing, _silent_peer) = tokio::io::duplex(64 * 1024);
    let remote_stack = RTcpTargetStackEP {
        did: DID::new("dev", "rtcp-silent-peer"),
        stack_port: DEFAULT_RTCP_STACK_PORT,
        explicit_port: true,
        bootstrap_stream_url: None,
    };
    let tunnel = RTcpTunnel::new(
        RTcpStreamBuildHelper::new(),
        DID::new("dev", "rtcp-silent-local"),
        &remote_stack,
        RtcpAddressResolutionContext::without_device_info(
            remote_stack.did.clone(),
            ResolveIpTargetKind::Unknown,
            ResolveIpZoneRelation::Unknown,
        ),
        false,
        EncryptedStream::new_control(
            Box::new(bearing) as RTcpBearingStream,
            &[71; 32],
            &[72; 16],
            EncryptionRole::Responder,
        ),
        None,
        None,
        [71; 32],
        &security,
        Arc::new(MockRTcpListener::new()),
        std::sync::Weak::new(),
    );
    tokio::time::timeout(Duration::from_secs(5), tunnel.run())
        .await
        .expect("an unanswered liveness probe must end the tunnel");
    assert!(tunnel.is_closed());
}

// A did:web Zone (e.g. charlie.me) publishes its ZoneDocument without the
// gateway's DeviceDocument; `rtcp://<zone>/` must dial and authenticate
// the default gateway device `did:web:ood1.<zone>` at its rtcp_port.
#[tokio::test]
async fn zone_target_resolves_the_published_gateway_device() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let zone_did = DID::new("rtcpzonegw", "charlie.me");
    let owner_did = DID::new("rtcpzonegw", "charlie");
    let foreign_zone_did = DID::new("rtcpzonegw", "mallory.me");
    let (owner_key, _) = test_device_config("zone-gw-owner");
    let (mut gateway, _) = test_device_config("zone-gw-ood1");
    let gateway_dev_did = gateway.id.clone();
    gateway.id = DID::new("rtcpzonegw", "ood1.charlie.me");
    gateway.owner = owner_did.clone();
    gateway.rtcp_port = Some(2981);
    let mut foreign_gateway = gateway.clone();
    foreign_gateway.id = DID::new("rtcpzonegw", "ood1.mallory.me");
    foreign_gateway.owner = DID::new("rtcpzonegw", "someone-else");
    let zone_doc = |did: &DID| {
        let mut zone = ZoneDocument::new(
            did.clone(),
            owner_did.clone(),
            owner_key.get_default_key().unwrap(),
        );
        zone.oods = vec!["ood1".parse().unwrap()];
        assert!(zone.devices.is_empty());
        EncodedDocument::JsonLd(serde_json::to_value(zone).unwrap())
    };
    let device_doc = |device: &DeviceDocument| {
        EncodedDocument::JsonLd(serde_json::to_value(device).unwrap())
    };
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        "rtcpzonegw",
        Arc::new(TestAuthorityProvider {
            docs: vec![
                (zone_did.clone(), "zone".to_string(), zone_doc(&zone_did)),
                (
                    gateway.id.clone(),
                    "device".to_string(),
                    device_doc(&gateway),
                ),
                (
                    foreign_zone_did.clone(),
                    "zone".to_string(),
                    zone_doc(&foreign_zone_did),
                ),
                (
                    foreign_gateway.id.clone(),
                    "device".to_string(),
                    device_doc(&foreign_gateway),
                ),
            ],
            negatives: vec![
                (
                    zone_did.clone(),
                    "device".to_string(),
                    DocumentStatus::Missing,
                ),
                (
                    foreign_zone_did.clone(),
                    "device".to_string(),
                    DocumentStatus::Missing,
                ),
            ],
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let inner = RTcpInner::new(
        DID::new("dev", "zone-gw-client"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );

    let identity = inner
        .resolve_handshake_identity(&zone_did)
        .await
        .expect("a zone target must resolve to its published gateway device");
    assert_eq!(identity.semantic_did, zone_did);
    assert_eq!(identity.canonical_dev_did, gateway_dev_did);
    assert_eq!(identity.rtcp_port, Some(2981));
    assert_eq!(identity.trust, RtcpIdentityTrust::MethodAuthorityCurrent);
    assert!(!identity.binds_logical_name);
    assert_eq!(
        identity.address_resolution.options.target_kind(),
        ResolveIpTargetKind::Zone
    );

    assert!(
        inner
            .resolve_handshake_identity(&foreign_zone_did)
            .await
            .is_err(),
        "a gateway device of another owner must not stand in for the zone"
    );
}

#[tokio::test]
async fn authority_current_handshake_takes_locker_answer_as_hosts_override() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let client = GLOBAL_NAME_CLIENT.get().unwrap();
    let remote_did = DID::new("rtcplockeroverride", "ood1.example");
    // method authority 不可达：只有 locker 的回答能让握手成功。
    client.set_method_authority(
        &remote_did.method,
        Arc::new(TestAuthorityProvider {
            docs: Vec::new(),
            negatives: Vec::new(),
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(true)),
        }),
    );
    let (mut device, _) = test_device_config("locked-ood");
    let device_dev_did = device.id.clone();
    device.id = remote_did.clone();
    client.lock_document(
        remote_did.clone(),
        DidDocType::Device,
        EncodedDocument::JsonLd(serde_json::to_value(&device).unwrap()),
        name_client::LockOptions::default(),
    );
    let inner = RTcpInner::new(
        DID::new("dev", "locker-override-client"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    assert_eq!(
        inner.security.peer_identity.requirement,
        RtcpPeerIdentityRequirement::AuthorityCurrent
    );

    let identity = inner
        .resolve_handshake_identity(&remote_did)
        .await
        .expect("a locker answer overrides the method authority under authority_current");
    assert_eq!(identity.semantic_did, remote_did);
    assert_eq!(identity.canonical_dev_did, device_dev_did);
    assert_eq!(identity.trust, RtcpIdentityTrust::TrustedHostSnapshot);
    assert_eq!(identity.resolver_id.as_deref(), Some("local-locker"));

    // 升级到 MethodAuthorityCurrent 的后台确认仍只认真实权威回答。
    let opts = inner.authority_current_opts();
    assert!(!opts.allow_local_lock() && !opts.allow_zone_lock());
    let result = resolve_did_ex(
        &remote_did,
        Some(DidDocType::Device),
        Revision::current(),
        opts.clone(),
    )
    .await
    .unwrap();
    assert!(!result.locked);
    assert!(select_authority_current(&result, opts.receipts()).is_none());
}

#[tokio::test]
async fn handshake_document_missing_device_and_zone_returns_not_found() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let remote_did = DID::new("rtcpmissingboth", "unpublished");
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        &remote_did.method,
        Arc::new(TestAuthorityProvider {
            docs: Vec::new(),
            negatives: Vec::new(),
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let inner = RTcpInner::new(
        DID::new("dev", "missing-documents-client"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );

    let err = inner
        .resolve_handshake_document(&remote_did)
        .await
        .unwrap_err();
    assert!(matches!(&err, NSError::NotFound(_)), "{err:?}");
    assert!(err.to_string().contains("#zone is not published"), "{err}");
    assert!(err.to_string().contains("#device is not published"), "{err}");
}

#[tokio::test]
async fn handshake_document_keeps_device_failure_when_zone_body_has_wrong_type() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let remote_did = DID::new("rtcpwrongzonetype", "unpublished-device");
    let (mut device, _) = test_device_config("wrong-zone");
    device.id = remote_did.clone();
    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        &remote_did.method,
        Arc::new(TestAuthorityProvider {
            docs: vec![(remote_did.clone(), "zone".to_string(),
                EncodedDocument::JsonLd(serde_json::to_value(device).unwrap()))],
            negatives: vec![(remote_did.clone(), "device".to_string(), DocumentStatus::Missing)],
            owner_bindings: Vec::new(),
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );
    let inner = RTcpInner::new(
        DID::new("dev", "wrong-zone-client"), "127.0.0.1:0".to_string(),
        None, None, Arc::new(MockRTcpListener::new()),
    );
    let err = inner.resolve_handshake_document(&remote_did).await.unwrap_err();
    let reason = err.to_string();
    assert!(reason.contains("#device is not published"), "{reason}");
    assert!(reason.contains("#zone has no authority-current document"), "{reason}");
    assert!(reason.contains("device document, requested zone"), "{reason}");
}

#[tokio::test]
async fn handshake_document_rejected_device_does_not_fall_back_to_zone() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    for status in [
        DocumentStatus::Invalid,
        DocumentStatus::Revoked,
        DocumentStatus::Tombstoned,
        DocumentStatus::Migrated,
    ] {
        let remote_did = DID::new(&format!("rtcprejected{}", status.as_str()), "zone");
        let (zone_document, _) = test_handshake_zone_document(&remote_did);
        GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
            &remote_did.method,
            Arc::new(TestAuthorityProvider {
                docs: vec![(remote_did.clone(), "zone".to_string(), zone_document)],
                negatives: vec![(remote_did.clone(), "device".to_string(), status.clone())],
                owner_bindings: Vec::new(),
                offline: Arc::new(AtomicBool::new(false)),
            }),
        );
        let inner = RTcpInner::new(
            DID::new("dev", "rejected-device-client"),
            "127.0.0.1:0".to_string(),
            None,
            None,
            Arc::new(MockRTcpListener::new()),
        );

        let err = inner
            .resolve_handshake_document(&remote_did)
            .await
            .expect_err("an explicitly rejected device must not use a zone document");
        match status {
            DocumentStatus::Invalid => {
                assert!(matches!(err, NSError::NotFound(_)), "{err:?}")
            }
            _ => assert!(matches!(err, NSError::Disabled(_)), "{err:?}"),
        }
    }
}

#[tokio::test]
async fn authority_negative_recovers_only_for_exact_remote_current_document() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_config = DeviceDocument::new_by_jwk(
        "recovery-owner",
        serde_json::from_value(owner_jwk).unwrap(),
    );
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let logical_did = DID::new("rtcpnegative", "recoverable-device");

    let (old_signing_key, _) = generate_ed25519_key();
    let old_jwk = encode_ed25519_sk_to_pk_jwk(&old_signing_key);
    let mut old_document =
        DeviceDocument::new_by_jwk("old-device", serde_json::from_value(old_jwk).unwrap());
    old_document.id = logical_did.clone();
    old_document.owner = owner_config.id.clone();
    let old_jwt = match old_document.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("old recovery document must be JWT"),
    };

    let (current_signing_key, _) = generate_ed25519_key();
    let current_jwk = encode_ed25519_sk_to_pk_jwk(&current_signing_key);
    let mut current_document = DeviceDocument::new_by_jwk(
        "current-device",
        serde_json::from_value(current_jwk).unwrap(),
    );
    current_document.id = logical_did.clone();
    current_document.owner = owner_config.id.clone();
    let current_jwt = match current_document.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("current recovery document must be JWT"),
    };
    let old_revision = DocRevision::of(&EncodedDocument::Jwt(old_jwt.clone())).unwrap();
    let current_revision =
        DocRevision::of(&EncodedDocument::Jwt(current_jwt.clone())).unwrap();
    assert_ne!(old_revision, current_revision);

    GLOBAL_NAME_CLIENT.get().unwrap().set_method_authority(
        "rtcpnegative",
        Arc::new(TestAuthorityProvider {
            docs: vec![(
                logical_did.clone(),
                "device".to_string(),
                EncodedDocument::Jwt(current_jwt.clone()),
            )],
            negatives: Vec::new(),
            owner_bindings: vec![(logical_did.clone(), owner_config.id)],
            offline: Arc::new(AtomicBool::new(false)),
        }),
    );

    let inner = RTcpInner::new(
        DID::new("dev", "negative-recovery-test-server"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    inner
        .tunnel_map
        .force_authority_negative(
            &logical_did.to_string(),
            Some(old_revision),
            "authority reported DifferentDocument",
        )
        .await;

    let err = inner
        .recover_negative_authority_candidate(&logical_did, &old_jwt)
        .await
        .expect_err("old snapshot must not clear authority Negative");
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("Current revision"),
        "unexpected recovery error: {}",
        err
    );
    assert!(
        inner
            .tunnel_map
            .authority_negative_snapshot(&logical_did.to_string())
            .await
            .is_some()
    );

    inner
        .recover_negative_authority_candidate(&logical_did, &current_jwt)
        .await
        .expect("exact RemoteAuthority Current document must recover identity");
    assert!(
        inner
            .tunnel_map
            .authority_negative_snapshot(&logical_did.to_string())
            .await
            .is_none()
    );
    assert!(
        inner
            .tunnel_map
            .authority_confirmed_revision(&logical_did.to_string(), &current_revision)
            .await
    );
}

// 权威锚定成功路径(doc/verify-did-document-jwt.md"RTCP 迁移示例"):
// 权威源给出 owner 绑定与当前发布集合证明时,resolve_source_device_info 走
// name-client 的 resolve_and_verify_device_document_jwt,source owner 取
// authz_owner(权威绑定,不是 payload 自声明)。纯 verify 不写 cache;
// 模拟持钥证明与授权完成后显式提交 Verified cache,之后即使权威源断网,
// strict resolve_did 也能命中,不再需要宽松策略。
#[tokio::test]
async fn test_rtcp_authority_anchored_known_owner_hits_trusted_cache() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;

    let (owner_signing_key, owner_pkcs8_bytes) = generate_ed25519_key();
    let owner_jwk = encode_ed25519_sk_to_pk_jwk(&owner_signing_key);
    let owner_did = DID::new("rtcpauth", "owner1");
    let owner_private_key = EncodingKey::from_ed_der(&owner_pkcs8_bytes);
    let owner_doc = OwnerDocument::new(
        owner_did.clone(),
        "owner1".to_string(),
        "owner1@rtcpauth".to_string(),
        serde_json::from_value(owner_jwk).unwrap(),
    );
    let owner_doc_encoded = owner_doc.encode(Some(&owner_private_key)).unwrap();

    let (device_signing_key, _device_pkcs8_bytes) = generate_ed25519_key();
    let device_jwk = encode_ed25519_sk_to_pk_jwk(&device_signing_key);
    let mut device_config =
        DeviceDocument::new_by_jwk("dev1", serde_json::from_value(device_jwk).unwrap());
    let device_dev_did = device_config.id.clone();
    let device_did = DID::new("rtcpauth", "dev1");
    device_config.id = device_did.clone();
    device_config.owner = owner_did.clone();
    let device_doc_jwt = match device_config.encode(Some(&owner_private_key)).unwrap() {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    // A cryptographically valid candidate for the same DID that is not
    // the authority's current body.  The new API reports this as
    // AuthorityFreshness::NotCurrent instead of folding it into verify.
    let mut superseded_device_config = device_config.clone();
    superseded_device_config.name = "superseded-dev1".to_string();
    let superseded_device_doc_jwt = match superseded_device_config
        .encode(Some(&owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    let revoked_device_did = DID::new("rtcpauth", "revoked1");
    let mut revoked_device_config = device_config.clone();
    revoked_device_config.id = revoked_device_did.clone();
    revoked_device_config.name = "revoked1".to_string();
    let revoked_device_doc_jwt = match revoked_device_config
        .encode(Some(&owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    // 越权候选:权威 owner 绑定是 owner1,文档却自声明一个 did:dev owner
    // 并用它的 key 签名。旧的自声明验证会放行("JWT 能被它自己声明的 owner
    // 验过"),权威锚定验证必须以 DeclaredOwnerMismatch 拒绝且不回落。
    let (rogue_owner_signing_key, rogue_owner_pkcs8_bytes) = generate_ed25519_key();
    let rogue_owner_jwk = encode_ed25519_sk_to_pk_jwk(&rogue_owner_signing_key);
    let rogue_owner_config = DeviceDocument::new_by_jwk(
        "rogue-owner",
        serde_json::from_value(rogue_owner_jwk).unwrap(),
    );
    let rogue_owner_private_key = EncodingKey::from_ed_der(&rogue_owner_pkcs8_bytes);
    let (rogue_device_signing_key, _) = generate_ed25519_key();
    let rogue_device_jwk = encode_ed25519_sk_to_pk_jwk(&rogue_device_signing_key);
    let mut rogue_device_config =
        DeviceDocument::new_by_jwk("dev2", serde_json::from_value(rogue_device_jwk).unwrap());
    let rogue_device_did = DID::new("rtcpauth", "dev2");
    rogue_device_config.id = rogue_device_did.clone();
    rogue_device_config.owner = rogue_owner_config.id.clone();
    let rogue_device_doc_jwt = match rogue_device_config
        .encode(Some(&rogue_owner_private_key))
        .unwrap()
    {
        EncodedDocument::Jwt(jwt) => jwt,
        _ => panic!("device config encode should return jwt"),
    };

    // 权威源:owner 文档与 device 文档当前发布(authority 回答带 owner 绑定);
    // revoked1 是类型级 revoked;dev2 未发布但 owner 绑定为 owner1,
    // 越权候选自报 did:dev owner,必须按 owner 不匹配拒绝且不回落。
    let provider = TestAuthorityProvider {
        docs: vec![
            (
                owner_did.clone(),
                "owner".to_string(),
                owner_doc_encoded.clone(),
            ),
            (
                device_did.clone(),
                "device".to_string(),
                EncodedDocument::Jwt(device_doc_jwt.clone()),
            ),
        ],
        negatives: vec![(
            revoked_device_did.clone(),
            "device".to_string(),
            DocumentStatus::Revoked,
        )],
        owner_bindings: vec![
            (device_did.clone(), owner_did.clone()),
            (rogue_device_did.clone(), owner_did.clone()),
            (revoked_device_did.clone(), owner_did.clone()),
        ],
        offline: Arc::new(AtomicBool::new(false)),
    };
    let offline = provider.offline.clone();
    GLOBAL_NAME_CLIENT
        .get()
        .unwrap()
        .set_method_authority("rtcpauth", Arc::new(provider));
    let authority_opts = ResolveOpts::default()
        .authority_only()
        .without_local_lock()
        .without_zone_lock()
        .with_force_authority_query();
    let resolved_owner = resolve_did_ex(
        &owner_did,
        Some(DidDocType::Owner),
        Revision::current(),
        authority_opts.clone(),
    )
    .await
    .unwrap();
    assert!(resolved_owner.select(&Revision::current()).is_some());
    let verified = verify_document(
        &device_did,
        Some(DidDocType::Device),
        &EncodedDocument::Jwt(device_doc_jwt.clone()),
        Revision::current(),
        authority_opts.clone(),
    )
    .await
    .unwrap();
    assert!(
        verified.success(&Revision::current()),
        "authority-anchored device document must verify: {}",
        verified.reason()
    );
    assert!(verified.is_published && verified.authority_receipt.is_some());
    let device_doc =
        DeviceDocument::decode(&EncodedDocument::Jwt(device_doc_jwt.clone()), None).unwrap();
    assert_eq!(
        RTcpInner::verified_owner(&device_doc, &verified),
        Some(owner_did.clone()),
        "known_owner requires trusted owner evidence"
    );
    let mut known_owner_inner = RTcpInner::new(
        DID::new("dev", "known-owner-admission-server"),
        "127.0.0.1:0".to_string(),
        None,
        None,
        Arc::new(MockRTcpListener::new()),
    );
    known_owner_inner
        .security
        .inbound_admission
        .named_min_relation = RtcpNamedMinRelation::KnownOwner;
    known_owner_inner
        .validate_named_relation(&device_doc, &verified)
        .expect("owner-backed AuthSubject must pass known_owner admission");

    // 既无 owner 递归依赖、也无权威锚定(模拟 trust 免签之外的"只有签名"情况)。
    let mut ownerless_verified = verified.clone();
    ownerless_verified.dependencies.clear();
    ownerless_verified.source_tier = Some(SourceTier::Normal);
    ownerless_verified.is_published = false;
    ownerless_verified.publish_evidence = None;
    ownerless_verified.authority_receipt = None;
    ownerless_verified.owner_binding = None;
    let err = known_owner_inner
        .validate_named_relation(&device_doc, &ownerless_verified)
        .expect_err("identity without trusted owner evidence must fail known_owner admission");
    assert!(
        matches!(err, TunnelError::DocumentError(_)),
        "unexpected error variant: {err:?}"
    );
    assert!(
        err.to_string().contains("no trusted owner evidence"),
        "unexpected error: {}",
        err
    );
    let verified_key = jwk_to_ed25519_pk(&device_doc.get_default_key().unwrap()).unwrap();
    assert_eq!(
        canonical_dev_did_from_ed25519_pk(&verified_key),
        device_dev_did
    );
    let verified_cache_entry = Some(PendingVerifiedCacheEntry {
        did: device_did.clone(),
        document: EncodedDocument::Jwt(device_doc_jwt.clone()),
        identity: VerifiedTunnelIdentity {
            logical_did: device_did.to_string(),
            canonical_dev_did: canonical_dev_did_from_ed25519_pk(&verified_key).to_string(),
            document_revision: verified.revision.clone().unwrap(),
        },
    });

    // Validity and freshness are separate: this candidate has the right
    // owner signature but the authority's current body is another document
    // at the same iat.  RTCP's policy must reject it before the self-declared fallback.
    let superseded_verified = verify_document(
        &device_did,
        Some(DidDocType::Device),
        &EncodedDocument::Jwt(superseded_device_doc_jwt.clone()),
        Revision::current(),
        authority_opts.clone(),
    )
    .await
    .unwrap();
    assert!(!superseded_verified.success(&Revision::current()));
    // 同 iat 的发布记录 hash 与输入不符是确定性 invalid(权威锚定了另一份
    // body);inbound 路径先按 definite 拒绝,不进入自报回落。
    assert!(
        RTcpInner::is_definite_verify_rejection(&superseded_verified)
            || RTcpInner::freshness_rejection(&superseded_verified).is_some(),
        "authority-current body mismatch must be rejected: {}",
        superseded_verified.reason()
    );
    assert!(
        superseded_verified.reason().contains("hash")
            || superseded_verified.reason().contains("conflict"),
        "unexpected reason: {}",
        superseded_verified.reason()
    );

    // Revoked/Tombstoned are terminal authority states: definite rejection
    // that may never enter self-declared verification or anonymous fallback.
    let revoked_verified = verify_document(
        &revoked_device_did,
        Some(DidDocType::Device),
        &EncodedDocument::Jwt(revoked_device_doc_jwt.clone()),
        Revision::current(),
        authority_opts.clone(),
    )
    .await
    .unwrap();
    assert!(
        RTcpInner::is_definite_verify_rejection(&revoked_verified)
            && revoked_verified.is_revoked,
        "unexpected report: {}",
        revoked_verified.reason()
    );

    // 越权候选被 Definite 拒绝,不回落:authority 绑定的 owner 是 owner1,
    // 文档自报的 did:dev owner 与之不符。
    let rogue_verified = verify_document(
        &rogue_device_did,
        Some(DidDocType::Device),
        &EncodedDocument::Jwt(rogue_device_doc_jwt.clone()),
        Revision::current(),
        authority_opts.clone(),
    )
    .await
    .unwrap();
    assert!(
        RTcpInner::is_definite_verify_rejection(&rogue_verified)
            && rogue_verified.reason().contains("owner"),
        "unexpected report: {}",
        rogue_verified.reason()
    );

    // verify_document 已把有效输入推进为 best;握手完成后只把身份交给隧道索引。
    let (_, cache_outcome) = RTcpInner::commit_verified_cache_entry(verified_cache_entry)
        .unwrap()
        .expect("authoritatively verified document should be staged for the index");
    assert!(cache_outcome.stored());

    // 已验证的 best 在权威源断网后仍可被 resolve_did 命中,与上一个测试的
    // 自报候选(不能成为 best)形成对照。
    offline.store(true, Ordering::SeqCst);
    let resolved = resolve_did(&device_did, Some(DidDocType::Device))
        .await
        .expect("strict resolve_did must hit the controlled cache entry");
    assert_eq!(resolved, EncodedDocument::Jwt(device_doc_jwt));
}

#[tokio::test]
async fn test_rtcp_stream() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let port1 = unused_tcp_port();
    let port2 = unused_tcp_port();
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

    let mut rtcp1 = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{port1}"),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp1);
    rtcp1.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test2", serde_json::from_value(jwk).unwrap());
    let id2 = device_config.id.clone();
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

    let mut rtcp2 = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{port2}"),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp2);
    rtcp2.start().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    {
        let tunnel = rtcp1
            .create_tunnel(Some(format!("{}:{port2}", id2.to_host_name()).as_str()))
            .await
            .unwrap();
        let mut stream = tunnel
            .open_stream_with_timeout("www.baidu.com:80", Duration::from_secs(60))
            .await
            .unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut buf = [0u8; 1024];
        let ret = stream.read(&mut buf).await;
        assert!(ret.is_ok());
        let len = ret.unwrap();
        assert_eq!(len, 4);
        assert_eq!(&buf[..len], b"test");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    {
        let tunnel = rtcp2
            .create_tunnel(Some(format!("{}:{port1}", id1.to_host_name()).as_str()))
            .await
            .unwrap();
        let mut stream = tunnel
            .open_stream_with_timeout("www.baidu.com:80", Duration::from_secs(60))
            .await
            .unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut buf = [0u8; 1024];
        let ret = stream.read(&mut buf).await;
        assert!(ret.is_ok());
        let len = ret.unwrap();
        assert_eq!(len, 4);
        assert_eq!(&buf[..len], b"test");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
}

struct NestedRtcpRelayFixture {
    rtcp_a: RTcp,
    _rtcp_b: RTcp,
    _rtcp_c: RTcp,
    id_a: DID,
    id_b: DID,
    id_c: DID,
    nested_url: Url,
    tunnel: Box<dyn TunnelBox>,
    reverse_tunnel: Box<dyn TunnelBox>,
    bootstrap_create_count: Arc<AtomicUsize>,
}

fn configure_nested_stress_limits(rtcp: &mut RTcp) {
    let mut security = RtcpSecurityConfig::default();
    security.inbound_admission.anonymous = RtcpAnonymousAdmission::Allow;
    security.limits.max_pending_stream_builds_per_tunnel = 2048;
    security.limits.stream_requests_per_second = 100_000;
    security.limits.stream_request_burst = 4096;
    rtcp.set_security_config(security).unwrap();
}

// `relay_names_target: false` leaves the relay hop as `rtcp://C/`, which
// create_tunnel completes to the outer remote B.
async fn setup_nested_rtcp_relay_fixture(
    test_name: &str,
    relay_names_target: bool,
) -> NestedRtcpRelayFixture {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let (port_a, port_b, port_c) = {
        let listener_a = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let listener_b = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let listener_c = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        (
            listener_a.local_addr().unwrap().port(),
            listener_b.local_addr().unwrap().port(),
            listener_c.local_addr().unwrap().port(),
        )
    };

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config = DeviceDocument::new_by_jwk(
        format!("{}-a", test_name).as_str(),
        serde_json::from_value(jwk).unwrap(),
    );
    let id_a = device_config.id.clone();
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

    let mut rtcp_a = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{}", port_a),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    configure_nested_stress_limits(&mut rtcp_a);
    let tunnel_manager = TunnelManager::new();
    rtcp_a.set_tunnel_manager(tunnel_manager.clone());
    let bootstrap_create_count = Arc::new(AtomicUsize::new(0));
    tunnel_manager.register_tunnel_builder(
        "rtcp",
        Arc::new(TestRtcpTunnelBuilder {
            inner: rtcp_a.inner.clone(),
            create_count: Some(bootstrap_create_count.clone()),
        }),
    );
    rtcp_a.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config = DeviceDocument::new_by_jwk(
        format!("{}-b", test_name).as_str(),
        serde_json::from_value(jwk).unwrap(),
    );
    let id_b = device_config.id.clone();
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

    let mut rtcp_b = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{}", port_b),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    configure_nested_stress_limits(&mut rtcp_b);
    rtcp_b.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config = DeviceDocument::new_by_jwk(
        format!("{}-c", test_name).as_str(),
        serde_json::from_value(jwk).unwrap(),
    );
    let id_c = device_config.id.clone();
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

    let relay_routes = HashMap::from([(
        id_b.to_host_name(),
        format!("127.0.0.1:{}", port_b).parse().unwrap(),
    )]);
    let mut rtcp_c = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{}", port_c),
        Some(pkcs8_bytes),
        None,
        Arc::new(RelayRTcpListener::new(relay_routes)),
    );
    configure_nested_stress_limits(&mut rtcp_c);
    rtcp_c.start().await.unwrap();

    tokio::time::sleep(Duration::from_secs(1)).await;

    let relay_target = if relay_names_target {
        format!("{}:{}", id_b.to_host_name(), port_b)
    } else {
        String::new()
    };
    let bootstrap_url = Url::parse(
        format!("rtcp://{}:{}/{}", id_c.to_host_name(), port_c, relay_target).as_str(),
    )
    .unwrap();
    let nested_remote_stack_id =
        build_rtcp_nested_remote_stack_id(&bootstrap_url, &id_b.to_host_name(), Some(port_b));

    let before_outer_tunnel = bootstrap_create_count.load(Ordering::SeqCst);
    let tunnel = tokio::time::timeout(
        Duration::from_secs(10),
        rtcp_a.create_tunnel(Some(nested_remote_stack_id.as_str())),
    )
    .await
    .expect("nested remote tunnel creation timed out")
    .expect("A should build the outer tunnel to B through C");
    assert!(
        bootstrap_create_count.load(Ordering::SeqCst) > before_outer_tunnel,
        "nested outer tunnel creation must obtain its bearing stream through bootstrap"
    );

    tokio::time::timeout(Duration::from_secs(10), tunnel.ping())
        .await
        .expect("nested remote tunnel ping timed out")
        .expect("nested remote tunnel ping failed");

    let nested_url = Url::parse(format!("rtcp://{}", nested_remote_stack_id).as_str()).unwrap();

    let reverse_tunnel_key = format!("{}_{}", id_b.to_string(), id_a.to_string());
    let reverse_tunnel = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(tunnel) = rtcp_b
                .inner
                .tunnel_map
                .get_tunnel(&reverse_tunnel_key)
                .await
            {
                break tunnel;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("B-side nested tunnel registration timed out");

    NestedRtcpRelayFixture {
        rtcp_a,
        _rtcp_b: rtcp_b,
        _rtcp_c: rtcp_c,
        id_a,
        id_b,
        id_c,
        nested_url,
        tunnel,
        reverse_tunnel: Box::new(reverse_tunnel),
        bootstrap_create_count,
    }
}

async fn open_echo_stream(
    tunnel: &dyn TunnelBox,
    stream_id: &str,
    payload: &[u8],
    context: &str,
) -> Box<dyn AsyncStream> {
    open_echo_stream_with_open_retries(tunnel, stream_id, payload, context, 1).await
}

async fn open_echo_stream_with_open_retries(
    tunnel: &dyn TunnelBox,
    stream_id: &str,
    payload: &[u8],
    context: &str,
    open_attempts: usize,
) -> Box<dyn AsyncStream> {
    let stream =
        open_stream_with_quota_retries(tunnel, stream_id, context, open_attempts).await;
    echo_stream(stream, payload, context).await
}

async fn echo_stream(
    mut stream: Box<dyn AsyncStream>,
    payload: &[u8],
    context: &str,
) -> Box<dyn AsyncStream> {
    match tokio::time::timeout(Duration::from_secs(60), stream.write_all(payload)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("{} stream write failed: {}", context, e),
        Err(_) => panic!("{} stream write timed out", context),
    }

    let mut buf = vec![0u8; payload.len()];
    match tokio::time::timeout(Duration::from_secs(60), stream.read_exact(&mut buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => panic!("{} stream read failed: {}", context, e),
        Err(_) => panic!("{} stream read timed out", context),
    }
    assert_eq!(buf, payload, "{} stream echo payload mismatch", context);

    stream
}

async fn open_stream_with_quota_retries(
    tunnel: &dyn TunnelBox,
    stream_id: &str,
    context: &str,
    open_attempts: usize,
) -> Box<dyn AsyncStream> {
    let open_attempts = open_attempts.max(1);
    for attempt in 1..=open_attempts {
        match tokio::time::timeout(
            Duration::from_secs(30),
            tunnel.open_stream_with_timeout(stream_id, Duration::from_secs(60)),
        )
        .await
        {
            Ok(Ok(stream)) => return stream,
            Ok(Err(e)) => {
                let error_message = e.to_string();
                let is_transient_rejection = error_message.contains("result=1")
                    || error_message.contains("result=2")
                    || error_message.contains("result=8");
                if is_transient_rejection && attempt < open_attempts {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
                panic!("{} stream open failed: {}", context, e);
            }
            Err(_) => panic!("{} stream open timed out", context),
        }
    }
    unreachable!("open_attempts is clamped to at least one");
}

async fn assert_concurrent_stream_opens(
    tunnel: Box<dyn TunnelBox>,
    stream_id_prefix: &'static str,
    count: usize,
) {
    // Keep the total stress count high while bounding simultaneous socket
    // creation. This still exercises concurrent forward/reverse opens
    // without making the test depend on a 2,000-connection burst.
    const MAX_IN_FLIGHT: usize = 64;
    async fn open_one(tunnel: Box<dyn TunnelBox>, prefix: &'static str, i: usize) {
        let stream_id = format!("{}{}.test:80", prefix, i);
        let stream =
            open_stream_with_quota_retries(tunnel.as_ref(), &stream_id, prefix, 500).await;
        drop(stream);
    }

    let mut streams = FuturesUnordered::new();
    let mut next = 0usize;
    while next < count && streams.len() < MAX_IN_FLIGHT {
        let tunnel = tunnel.clone();
        let i = next;
        next += 1;
        streams.push(open_one(tunnel, stream_id_prefix, i));
    }

    let mut completed = 0usize;
    while streams.next().await.is_some() {
        completed += 1;
        if next < count {
            let tunnel = tunnel.clone();
            let i = next;
            next += 1;
            streams.push(open_one(tunnel, stream_id_prefix, i));
        }
    }
    assert_eq!(completed, count, "{} streams opened", stream_id_prefix);
}

#[tokio::test]
async fn test_rtcp_nested_remote_rebinds_transport_via_rtcp_relay() {
    let fixture = setup_nested_rtcp_relay_fixture("nested-flow", false).await;

    let nested_status = tokio::time::timeout(
        Duration::from_secs(10),
        fixture
            .rtcp_a
            .probe_url(&fixture.nested_url, &TunnelProbeOptions::default()),
    )
    .await
    .expect("nested remote probe timed out")
    .expect("nested remote probe failed");
    assert_eq!(
        nested_status.state,
        crate::tunnel_url_status::TunnelUrlState::Reachable
    );
    assert_eq!(
        nested_status.source,
        crate::tunnel_url_status::TunnelUrlStatusSource::ExistingTunnel
    );
    assert!(
        nested_status
            .runtime_tunnel_key
            .as_deref()
            .unwrap_or_default()
            .contains("|bootstrap=rtcp://"),
        "nested probe must report a bootstrap-qualified tunnel key: {:?}",
        nested_status.runtime_tunnel_key
    );

    let before_business_stream = fixture.bootstrap_create_count.load(Ordering::SeqCst);
    let stream = open_echo_stream(
        fixture.tunnel.as_ref(),
        "test:80",
        b"test",
        "nested remote forward",
    )
    .await;
    assert!(
        fixture.bootstrap_create_count.load(Ordering::SeqCst) > before_business_stream,
        "nested business stream open must replay the bootstrap transport"
    );

    let before_reverse_stream = fixture.bootstrap_create_count.load(Ordering::SeqCst);
    let reverse_stream = open_echo_stream(
        fixture.reverse_tunnel.as_ref(),
        "reverse.test:80",
        b"back",
        "nested remote reverse",
    )
    .await;
    assert!(
        fixture.bootstrap_create_count.load(Ordering::SeqCst) > before_reverse_stream,
        "B-side reverse open should make A replay the bootstrap transport"
    );
    drop(stream);

    let control_status_while_reverse_stream_open = tokio::time::timeout(
        Duration::from_secs(10),
        fixture
            .rtcp_a
            .probe_url(&fixture.nested_url, &TunnelProbeOptions::default()),
    )
    .await
    .expect("nested remote control probe timed out while reverse stream is open")
    .expect("nested remote control probe failed while reverse stream is open");
    assert_eq!(
        control_status_while_reverse_stream_open.state,
        crate::tunnel_url_status::TunnelUrlState::Reachable
    );
    assert_eq!(
        control_status_while_reverse_stream_open.source,
        crate::tunnel_url_status::TunnelUrlStatusSource::ExistingTunnel
    );
    drop(reverse_stream);

    assert_ne!(fixture.id_a, fixture.id_b);
    assert_ne!(fixture.id_b, fixture.id_c);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn test_rtcp_nested_remote_concurrent_streams_via_rtcp_relay() {
    let fixture = setup_nested_rtcp_relay_fixture("nested-concurrent", true).await;
    let concurrent_stream_count = 1000usize;

    let before_concurrent_streams = fixture.bootstrap_create_count.load(Ordering::SeqCst);
    tokio::join!(
        assert_concurrent_stream_opens(
            fixture.tunnel.clone(),
            "forward",
            concurrent_stream_count,
        ),
        assert_concurrent_stream_opens(
            fixture.reverse_tunnel.clone(),
            "reverse",
            concurrent_stream_count,
        ),
    );
    assert!(
        fixture.bootstrap_create_count.load(Ordering::SeqCst)
            >= before_concurrent_streams + (concurrent_stream_count * 2),
        "each concurrent forward and reverse stream should replay the bootstrap transport"
    );

    let _forward_after_stress = open_echo_stream(
        fixture.tunnel.as_ref(),
        "forward-after-stress.test:80",
        b"forward-after-stress",
        "forward after concurrent open stress",
    )
    .await;

    let _reverse_after_stress = open_echo_stream(
        fixture.reverse_tunnel.as_ref(),
        "reverse-after-stress.test:80",
        b"reverse-after-stress",
        "reverse after concurrent open stress",
    )
    .await;
}

#[tokio::test]
async fn test_rtcp_datagram() {
    let _ = init_name_lib_for_test(&HashMap::new()).await;
    let port1 = unused_tcp_port();
    let port2 = unused_tcp_port();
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

    let mut rtcp1 = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{port1}"),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp1);
    rtcp1.start().await.unwrap();

    let (signing_key, pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let device_config =
        DeviceDocument::new_by_jwk("test2", serde_json::from_value(jwk).unwrap());
    let id2 = device_config.id.clone();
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

    let mut rtcp2 = RTcp::new(
        device_config.id,
        format!("127.0.0.1:{port2}"),
        Some(pkcs8_bytes),
        None,
        Arc::new(MockRTcpListener::new()),
    );
    allow_anonymous(&mut rtcp2);
    rtcp2.start().await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    {
        let tunnel = rtcp1
            .create_tunnel(Some(format!("{}:{port2}", id2.to_host_name()).as_str()))
            .await
            .unwrap();
        let stream = tunnel
            .create_datagram_client_with_timeout("www.baidu.com:80", Duration::from_secs(60))
            .await
            .unwrap();
        stream.send_datagram(b"test").await.unwrap();
        let mut buf = [0u8; 1024];
        let ret = stream.recv_datagram(&mut buf).await;
        assert!(ret.is_ok());
        let len = ret.unwrap();
        assert_eq!(len, 4);
        assert_eq!(&buf[..len], b"test");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    log::info!("test_rtcp_datagram end");

    {
        let tunnel = rtcp2
            .create_tunnel(Some(format!("{}:{port1}", id1.to_host_name()).as_str()))
            .await
            .unwrap();
        let stream = tunnel
            .create_datagram_client_with_timeout("www.baidu.com:80", Duration::from_secs(60))
            .await
            .unwrap();
        stream.send_datagram(b"test").await.unwrap();
        let mut buf = [0u8; 1024];
        let ret = stream.recv_datagram(&mut buf).await;
        assert!(ret.is_ok());
        let len = ret.unwrap();
        assert_eq!(len, 4);
        assert_eq!(&buf[..len], b"test");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    log::info!("test_rtcp_datagram2 end");
}

const RECONNECT_TEST_STREAM_ID: &str = "0123456789abcdef0123456789abcdef";

// An address nothing listens on, so a connect to it is refused.
async fn refused_local_addr() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

// The address that carried the previous stream is dialed without looking the
// peer's address list up again.
#[tokio::test]
async fn reconnect_dials_last_addr_without_resolving() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let last_addr = listener.local_addr().unwrap();
    let resolved = Arc::new(AtomicUsize::new(0));
    let counter = resolved.clone();

    let (_stream, remote_addr, _local_addr, _rtt) =
        RTcpTunnel::race_reconnect_addrs(last_addr, RECONNECT_TEST_STREAM_ID, || async move {
            counter.fetch_add(1, Ordering::SeqCst);
            Vec::new()
        })
        .await
        .unwrap();

    assert_eq!(remote_addr, last_addr);
    assert_eq!(resolved.load(Ordering::SeqCst), 0);

    let (mut accepted, _) = listener.accept().await.unwrap();
    let mut hello = [0u8; 34];
    accepted.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello[..2], &[0, 0]);
    assert_eq!(&hello[2..], RECONNECT_TEST_STREAM_ID.as_bytes());
}

// A refused last address moves on to the resolved list at once, instead of
// sitting out the stagger delay first.
#[tokio::test]
async fn reconnect_falls_back_as_soon_as_last_addr_is_refused() {
    let last_addr = refused_local_addr().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fallback_addr = listener.local_addr().unwrap();
    let resolved = Arc::new(AtomicUsize::new(0));
    let counter = resolved.clone();

    let started = std::time::Instant::now();
    let (_stream, remote_addr, _local_addr, _rtt) =
        RTcpTunnel::race_reconnect_addrs(last_addr, RECONNECT_TEST_STREAM_ID, || async move {
            counter.fetch_add(1, Ordering::SeqCst);
            vec![fallback_addr]
        })
        .await
        .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(remote_addr, fallback_addr);
    assert_eq!(resolved.load(Ordering::SeqCst), 1);
    // Windows keeps retrying a refused connect for a second or two before it
    // reports the failure, so "at once" can only be observed elsewhere.
    if cfg!(not(windows)) {
        assert!(
            elapsed < DIRECT_CONNECT_ATTEMPT_DELAY,
            "fallback took {:?}",
            elapsed
        );
    }
}

#[tokio::test]
async fn reconnect_reports_every_refused_candidate() {
    let last_addr = refused_local_addr().await;
    let fallback_addr = refused_local_addr().await;

    let errors =
        RTcpTunnel::race_reconnect_addrs(last_addr, RECONNECT_TEST_STREAM_ID, || async move {
            vec![fallback_addr]
        })
        .await
        .unwrap_err();

    assert_eq!(errors.len(), 2);
    assert!(errors[0].starts_with(&last_addr.to_string()));
    assert!(errors[1].starts_with(&fallback_addr.to_string()));
}

// --- create_tunnel: reuse a live tunnel from the recent resolution ----------

// Overrides PEER_IDENTITY_FRESH_FOR so a test can make a cached resolution
// stale without waiting for it.
fn set_peer_identity_fresh_for(rtcp: &mut RTcp, fresh_for: Duration) {
    Arc::get_mut(&mut rtcp.inner).unwrap().peer_identities = crate::RevalidatingCache::new(
        fresh_for,
        PEER_IDENTITY_USABLE_FOR,
        PEER_IDENTITY_CACHE_CAPACITY,
    );
}

fn cached_peer_dev_did(rtcp: &RTcp, target_did: &str) -> Option<DID> {
    rtcp.inner
        .peer_identities
        .get(target_did)
        .map(|cached| cached.value.canonical_dev_did)
}

// Waits until the resolution cached for `target_did` names `expected`
// (None: until nothing is cached for it).
async fn wait_for_peer_identity(rtcp: &RTcp, target_did: &str, expected: Option<&DID>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while cached_peer_dev_did(rtcp, target_did).as_ref() != expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "cached identity of {} stayed {:?}, expected {:?}",
            target_did,
            cached_peer_dev_did(rtcp, target_did).map(|did| did.to_string()),
            expected.map(|did| did.to_string())
        )
    });
}

struct NamedTunnelFixture {
    _server: RTcp,
    client: RTcp,
    alias: String,
    stack_id: String,
    tunnel_key: String,
    tunnel_instance: u64,
}

impl NamedTunnelFixture {
    async fn new(alias: &str, fresh_for: Duration) -> Self {
        let _ = init_name_lib_for_test(&HashMap::new()).await;
        let (server_config, server_key) = test_device_config("recent-identity-server");
        let (client_config, client_key) = test_device_config("recent-identity-client");
        cache_test_device(&server_config).await;
        cache_test_device(&client_config).await;
        add_rtcp_alias(alias, &server_config.id).await;

        let server_port = unused_tcp_port();
        let mut server = RTcp::new(
            server_config.id.clone(),
            format!("127.0.0.1:{}", server_port),
            Some(server_key),
            None,
            Arc::new(MockRTcpListener::new()),
        );
        allow_named_key_fallback(&mut server);
        server.start().await.unwrap();
        let mut client = RTcp::new(
            client_config.id.clone(),
            format!("127.0.0.1:{}", unused_tcp_port()),
            Some(client_key),
            None,
            Arc::new(MockRTcpListener::new()),
        );
        enable_txt_bootstrap(&mut client);
        set_peer_identity_fresh_for(&mut client, fresh_for);
        client.start().await.unwrap();

        let stack_id = format!("{}:{}", alias, server_port);
        let tunnel = client.create_tunnel(Some(&stack_id)).await.unwrap();
        tunnel.ping().await.unwrap();
        let tunnel_key = format!(
            "{}_{}",
            client_config.id.to_string(),
            server_config.id.to_string()
        );
        let tunnel_instance = wait_for_current_tunnel(&client.inner.tunnel_map, &tunnel_key, None)
            .await
            .instance_id();
        Self {
            _server: server,
            client,
            alias: alias.to_string(),
            stack_id,
            tunnel_key,
            tunnel_instance,
        }
    }

    fn cache_key(&self) -> String {
        parse_rtcp_stack_id_checked(&self.stack_id)
            .unwrap()
            .did
            .to_string()
    }

    fn cached_dev_did(&self) -> Option<DID> {
        cached_peer_dev_did(&self.client, &self.cache_key())
    }

    // Point the alias at a device that has no tunnel and is not listening.
    async fn rebind_alias_to_another_device(&self) -> DID {
        let (other_config, _) = test_device_config("recent-identity-other");
        add_rtcp_alias(&self.alias, &other_config.id).await;
        other_config.id
    }

    async fn assert_reuses_the_first_tunnel(&self) {
        let tunnel = self
            .client
            .create_tunnel(Some(&self.stack_id))
            .await
            .unwrap();
        tunnel.ping().await.unwrap();
        assert_eq!(
            self.client
                .inner
                .tunnel_map
                .get_tunnel(&self.tunnel_key)
                .await
                .unwrap()
                .instance_id(),
            self.tunnel_instance
        );
    }

    async fn wait_for_cached_dev_did(&self, expected: Option<&DID>) {
        wait_for_peer_identity(&self.client, &self.cache_key(), expected).await;
    }
}

#[tokio::test]
async fn named_target_reuses_live_tunnel_without_resolving_again() {
    let fixture = NamedTunnelFixture::new(
        "rtcp-recent-fresh.devtests.org",
        PEER_IDENTITY_FRESH_FOR,
    )
    .await;
    let other = fixture.rebind_alias_to_another_device().await;
    // A resolution made now would name the other device...
    let alias_did = parse_rtcp_stack_id_checked(&fixture.stack_id).unwrap().did;
    assert_eq!(
        fixture
            .client
            .inner
            .resolve_remote_tunnel_dev_did(&alias_did)
            .await
            .unwrap(),
        other
    );

    // ...so getting the first tunnel back means none was made.
    fixture.assert_reuses_the_first_tunnel().await;
    assert_ne!(fixture.cached_dev_did(), Some(other));
}

#[tokio::test]
async fn stale_named_target_is_revalidated_off_the_open_path() {
    let fixture =
        NamedTunnelFixture::new("rtcp-recent-stale.devtests.org", Duration::ZERO).await;
    let other = fixture.rebind_alias_to_another_device().await;

    // The stale resolution still serves this call; the re-bound name is picked
    // up behind it.
    fixture.assert_reuses_the_first_tunnel().await;
    fixture.wait_for_cached_dev_did(Some(&other)).await;

    // From here on the name no longer selects the old device's tunnel.
    let remote_stack = parse_rtcp_stack_id_checked(&fixture.stack_id).unwrap();
    assert!(
        fixture
            .client
            .inner
            .reuse_tunnel_by_recent_identity(&remote_stack)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn failed_revalidation_stops_reuse_without_resolving() {
    let fixture =
        NamedTunnelFixture::new("rtcp-recent-revoked.devtests.org", Duration::ZERO).await;
    // The name stops publishing a device key.
    add_nameinfo_cache(
        &fixture.alias,
        NameInfo::from_address(&fixture.alias, "127.0.0.1".parse().unwrap()),
    )
    .await
    .unwrap();

    fixture.assert_reuses_the_first_tunnel().await;
    fixture.wait_for_cached_dev_did(None).await;

    // With nothing cached the call resolves first, and fails like it did
    // before the fast path existed, even though the tunnel is still up.
    match fixture.client.create_tunnel(Some(&fixture.stack_id)).await {
        Ok(_) => panic!("a name without a device key must not reuse the old tunnel"),
        Err(TunnelError::DocumentError(_)) => {}
        Err(other) => panic!("unexpected error: {other}"),
    }
    assert!(
        fixture
            .client
            .inner
            .tunnel_map
            .get_tunnel(&fixture.tunnel_key)
            .await
            .is_some()
    );
}
