use super::*;

#[test]
fn test_normalize_sn_auth_db_url() {
    assert_eq!(
        normalize_sn_auth_db_url("http://127.0.0.1:8080"),
        "http://127.0.0.1:8080/s2s/sn-auth-db"
    );
    assert_eq!(
        normalize_sn_auth_db_url("http://127.0.0.1:8080/s2s/sn-auth-db/"),
        "http://127.0.0.1:8080/s2s/sn-auth-db"
    );
    assert_eq!(
        normalize_sn_auth_db_s2s_url("http://127.0.0.1:8080"),
        "http://127.0.0.1:8080/s2s/sn-auth-db"
    );
    assert_eq!(
        normalize_sn_auth_db_s2s_url("http://127.0.0.1:8080/s2s/sn-auth-db/"),
        "http://127.0.0.1:8080/s2s/sn-auth-db"
    );
}

#[test]
fn test_register_with_relay_owner_did_wire_compatibility() {
    let legacy = serde_json::json!({
        "active_code": "test-code",
        "username": "alice",
        "email": "alice@example.com",
        "password_hash": "hash",
        "password_salt": "salt",
        "password_algo": "pbkdf2"
    });
    let mut req: RegisterUserWithRelayAllocationReq = parse_request(legacy).unwrap();
    assert_eq!(req.owner_did, None);

    req.owner_did = Some("did:bns:alice".to_string());
    let params = serde_json::to_value(&req).unwrap();
    assert_eq!(params["owner_did"], "did:bns:alice");
    let parsed: RegisterUserWithRelayAllocationReq = parse_request(params).unwrap();
    assert_eq!(parsed, req);
}

#[test]
fn test_hot_path_reads_are_cached_and_mutations_invalidate() {
    for method in [
        METHOD_GET_USER_INFO,
        METHOD_GET_USER_BY_DOMAIN,
        METHOD_GET_ZONE_INFO,
        METHOD_GET_ZONE_RELAY,
    ] {
        assert!(is_cached_auth_db_read(method), "{method}");
        assert!(!auth_db_method_invalidates_read_cache(method), "{method}");
    }

    for method in [
        METHOD_UPDATE_USER_SELF_CERT,
        METHOD_UPDATE_PASSWORD_CREDENTIAL,
        METHOD_ACTIVATE_USER_DOMAIN_BINDING,
        METHOD_UNBIND_USER_DOMAIN,
        METHOD_UPDATE_ZONE_INFO,
        METHOD_UPDATE_ZONE_RELAY_SN,
    ] {
        assert!(!is_cached_auth_db_read(method), "{method}");
        assert!(auth_db_method_invalidates_read_cache(method), "{method}");
    }

    assert!(!is_cached_auth_db_read(METHOD_GET_AUTH));
    assert!(!auth_db_method_invalidates_read_cache(METHOD_GET_AUTH));
}

#[test]
fn test_krpc_client_clones_share_read_cache() {
    let client = SnAuthDbClient::new_krpc(Arc::new(kRPC::new(
        "http://127.0.0.1:1/s2s/sn-auth-db",
        None,
    )));
    let cloned = client.clone();

    let (SnAuthDbClient::KRPC(client), SnAuthDbClient::KRPC(cloned)) = (&client, &cloned)
    else {
        panic!("new_krpc must create the cached remote variant");
    };
    assert!(Arc::ptr_eq(client, cloned));
}

#[tokio::test]
async fn test_krpc_client_serves_cached_negative_read_without_transport() {
    let client = SnAuthDbClient::new_krpc(Arc::new(kRPC::new(
        "http://127.0.0.1:1/s2s/sn-auth-db",
        None,
    )));
    let SnAuthDbClient::KRPC(remote) = &client else {
        panic!("new_krpc must create the cached remote variant");
    };
    let request = SnAuthDbUsernameReq::new("missing-user");
    let key = RemoteReadCache::key(METHOD_GET_USER_INFO, &request).unwrap();
    remote.read_cache.insert(
        key,
        serde_json::to_value(SnAuthDbRpcEnvelope::success(None::<SNUserInfo>)).unwrap(),
    );

    assert!(client
        .get_user_info("missing-user")
        .await
        .unwrap()
        .is_none());
}

#[test]
fn test_unit_envelope_roundtrip_allows_null_result() {
    let value = serde_json::to_value(SnAuthDbRpcEnvelope::success(())).unwrap();
    let envelope: SnAuthDbRpcEnvelope<Value> = serde_json::from_value(value).unwrap();

    assert!(envelope.into_result().is_ok());
}

#[test]
fn test_optional_envelope_roundtrip_preserves_null_success() {
    let value = serde_json::to_value(SnAuthDbRpcEnvelope::success(None::<String>)).unwrap();
    assert_eq!(value["result"], Value::Null);

    let envelope: SnAuthDbRpcEnvelope<Option<String>> = serde_json::from_value(value).unwrap();

    assert_eq!(envelope.into_result().unwrap(), None);
}

#[test]
fn test_error_envelope_null_result_does_not_parse_response_type() {
    let value = serde_json::to_value(SnAuthDbRpcEnvelope::<String>::failure(sn_err!(
        SnErrorCode::NotFound,
        "missing"
    )))
    .unwrap();
    assert_eq!(value["result"], Value::Null);

    let envelope: SnAuthDbRpcEnvelope<String> = serde_json::from_value(value).unwrap();
    let error = envelope.into_result().unwrap_err();

    assert_eq!(error.code(), SnErrorCode::NotFound);
}

#[test]
fn test_relay_registration_wire_requires_two_canonical_typed_ips() {
    let base = serde_json::json!({
        "relay_id": "relay-a",
        "relay_sn": "relay-a.example",
        "ips": ["192.0.2.10", "2001:db8::10"],
        "public_host": "relay-a.example",
        "http_endpoint": null,
        "rtcp_endpoint": null,
        "region": "test",
        "isp": null,
        "tags": [],
        "capabilities": ["rtcp_relay"],
        "status": "active",
        "capacity_score": 100
    });
    let registration: RelayNodeRegistration =
        serde_json::from_value(base.clone()).expect("valid typed IP pair");
    assert_eq!(
        serde_json::to_value(registration).unwrap()["ips"],
        serde_json::json!(["192.0.2.10", "2001:db8::10"])
    );

    for ips in [
        serde_json::json!(["192.0.2.10"]),
        serde_json::json!(["192.0.2.10", "2001:db8::10", "198.51.100.10"]),
        serde_json::json!(["192.0.2.10:443", "2001:db8::10"]),
        serde_json::json!(["192.0.2.10", "fe80::1%eth0"]),
        serde_json::json!(["192.0.2.10", "2001:0db8::10"]),
    ] {
        let mut invalid = base.clone();
        invalid["ips"] = ips;
        assert!(
            serde_json::from_value::<RelayNodeRegistration>(invalid).is_err(),
            "invalid relay IP pair must be rejected"
        );
    }
}

#[test]
fn test_relay_s2s_method_names_are_stable() {
    assert_eq!(
        METHOD_GET_RELAY_NODES_IP_MAP,
        "sn_auth_db.get_relay_nodes_ip_map"
    );
    assert_eq!(METHOD_ALLOCATE_ZONE_RELAY, "sn_auth_db.allocate_zone_relay");
    assert_eq!(
        METHOD_CHECK_RELAY_ADMISSION,
        "sn_auth_db.check_relay_admission"
    );
}

async fn dispatch<T: DeserializeOwned>(
    handler: &SnAuthDbRpcHandler<crate::SqliteSnAuthDB>,
    method: &str,
    params: Value,
) -> SnResult<T> {
    use std::net::{IpAddr, Ipv4Addr};
    let request = RPCRequest::new(method, params);
    let response = handler
        .handle_rpc_call(request, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await
        .map_err(|e| {
            sn_err!(
                SnErrorCode::RemoteError,
                "loopback RPC transport failed: {}",
                e
            )
        })?;
    let value = match response.result {
        RPCResult::Success(value) => value,
        RPCResult::Failed(error) => {
            return Err(sn_err!(SnErrorCode::RemoteError, "{}", error));
        }
    };
    serde_json::from_value::<SnAuthDbRpcEnvelope<T>>(value)
        .map_err(|e| sn_err!(SnErrorCode::RemoteError, "decode envelope failed: {}", e))?
        .into_result()
}

async fn new_loopback_handler() -> (tempfile::TempDir, SnAuthDbRpcHandler<crate::SqliteSnAuthDB>)
{
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("auth.sqlite3");
    let db = crate::SqliteSnAuthDB::new_by_path(path.to_string_lossy().as_ref())
        .await
        .unwrap();
    db.initialize_database().await.unwrap();
    (temp, SnAuthDbRpcHandler::new(db))
}

#[tokio::test]
async fn test_relay_rpc_handler_roundtrips_node_map_and_not_modified() {
    use std::net::IpAddr;

    let (_temp, handler) = new_loopback_handler().await;
    let registration = RelayNodeRegistration {
        relay_id: "relay-a".to_string(),
        relay_sn: "relay-a.example".to_string(),
        ips: [
            "192.0.2.60".parse().unwrap(),
            "2001:db8::60".parse().unwrap(),
        ],
        public_host: "relay-a.example".to_string(),
        http_endpoint: None,
        rtcp_endpoint: None,
        region: None,
        isp: None,
        tags: Vec::new(),
        capabilities: Vec::new(),
        status: None,
        capacity_score: Some(100),
    };
    let node: RelayNode = dispatch(
        &handler,
        METHOD_REGISTER_RELAY_NODE,
        serde_json::to_value(registration).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        node.ips,
        [
            "192.0.2.60".parse::<IpAddr>().unwrap(),
            "2001:db8::60".parse::<IpAddr>().unwrap()
        ]
    );

    let snapshot: Option<RelayNodeIpMapSnapshot> = dispatch(
        &handler,
        METHOD_GET_RELAY_NODES_IP_MAP,
        serde_json::to_value(RelayNodeIpMapReq::default()).unwrap(),
    )
    .await
    .unwrap();
    let snapshot = snapshot.unwrap();
    assert_eq!(snapshot.nodes.len(), 1);
    let not_modified: Option<RelayNodeIpMapSnapshot> = dispatch(
        &handler,
        METHOD_GET_RELAY_NODES_IP_MAP,
        serde_json::to_value(RelayNodeIpMapReq {
            if_revision: Some(snapshot.revision),
        })
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(not_modified.is_none());
}

/// owner-key 注册 wire request 携带三个密码 credential 字段 round-trip；
/// 旧 `sn_auth_db.create_auth` 与短 alias `create_auth` 均已从路由删除，
/// 统一返回 unknown method（contract v3 breaking change）。
#[tokio::test]
async fn test_owner_key_registration_roundtrip_and_create_auth_routes_removed() {
    use std::net::{IpAddr, Ipv4Addr};

    let (_temp, handler) = new_loopback_handler().await;
    dispatch::<()>(
        &handler,
        METHOD_INSERT_ACTIVATION_CODE,
        serde_json::to_value(SnAuthDbInsertActivationCodeReq::new("owner-code")).unwrap(),
    )
    .await
    .unwrap();

    let req = RegisterUserWithOwnerKeyReq {
        active_code: "owner-code".to_string(),
        username: "alice".to_string(),
        email: "alice@example.com".to_string(),
        password_hash: "wire-hash".to_string(),
        password_salt: "wire-salt".to_string(),
        password_algo: "pbkdf2".to_string(),
        public_key: r#"{"crv":"Ed25519","kty":"OKP","x":"alice-x"}"#.to_string(),
        zone_config: "zone-cfg".to_string(),
        user_domain: Some("alice.me".to_string()),
        sn_ips: None,
    };
    let registered: bool = dispatch(
        &handler,
        METHOD_REGISTER_USER_WITH_OWNER_KEY,
        serde_json::to_value(&req).unwrap(),
    )
    .await
    .unwrap();
    assert!(registered);

    // 凭证与账号在同一事务落库，get_auth 可读回三个 credential 字段。
    let auth: Option<SnAuthInfo> = dispatch(
        &handler,
        METHOD_GET_AUTH,
        serde_json::to_value(SnAuthDbUsernameReq::new("alice")).unwrap(),
    )
    .await
    .unwrap();
    let auth = auth.expect("auth row must exist");
    assert_eq!(auth.password_hash, "wire-hash");
    assert_eq!(auth.password_salt, "wire-salt");
    assert_eq!(auth.password_algo, "pbkdf2");

    dispatch::<()>(
        &handler,
        METHOD_UPDATE_PASSWORD_CREDENTIAL,
        serde_json::to_value(SnAuthDbUpdatePasswordCredentialReq::new(
            "alice", "new-hash", "new-salt", "pbkdf2",
        ))
        .unwrap(),
    )
    .await
    .unwrap();
    let auth: Option<SnAuthInfo> = dispatch(
        &handler,
        METHOD_GET_AUTH,
        serde_json::to_value(SnAuthDbUsernameReq::new("alice")).unwrap(),
    )
    .await
    .unwrap();
    let auth = auth.expect("auth row must exist");
    assert_eq!(auth.password_hash, "new-hash");
    assert_eq!(auth.password_salt, "new-salt");

    // 缺 credential 字段的旧版 wire request 解析失败（schema 强制同步升级）。
    let mut legacy = serde_json::to_value(&req).unwrap();
    legacy.as_object_mut().unwrap().remove("password_hash");
    legacy.as_object_mut().unwrap().remove("password_salt");
    legacy.as_object_mut().unwrap().remove("password_algo");
    let request = RPCRequest::new(METHOD_REGISTER_USER_WITH_OWNER_KEY, legacy);
    let error = handler
        .handle_rpc_call(request, IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await
        .unwrap_err();
    assert!(matches!(error, RPCErrors::ParseRequestError(_)));

    for method in ["sn_auth_db.create_auth", "create_auth"] {
        let request = RPCRequest::new(
            method,
            serde_json::json!({
                "username": "alice",
                "password_hash": "h",
                "password_salt": "s",
                "password_algo": "pbkdf2",
            }),
        );
        let error = handler
            .handle_rpc_call(request, IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, RPCErrors::UnknownMethod(m) if m == method),
            "{method} must be unknown, got {error:?}"
        );
    }
}
