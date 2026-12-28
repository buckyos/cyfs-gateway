use super::*;

fn compact_test_jwt(payload: &Value) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    format!(
        "{}.{}.signature",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap())
    )
}

#[derive(Default)]
struct StaticBnsReader {
    owners: HashMap<String, BnsOwner>,
    documents: HashMap<(String, String), BnsDocument>,
    unavailable: bool,
}

#[async_trait]
impl BnsDocumentReader for StaticBnsReader {
    async fn resolve_owner(&self, name: &str) -> SnResolverResult<Option<BnsOwner>> {
        if self.unavailable {
            return Err(SnResolverError::backend("static BNS backend unavailable"));
        }
        Ok(self.owners.get(name).cloned())
    }

    async fn get_document(
        &self,
        name: &str,
        doc_type: &str,
    ) -> SnResolverResult<Option<BnsDocument>> {
        Ok(self
            .documents
            .get(&(name.to_string(), doc_type.to_string()))
            .cloned())
    }
}

#[derive(Default)]
struct StaticAuthReader {
    users: HashMap<String, SNUserInfo>,
    bindings: Vec<(String, String)>,
    records: HashMap<(String, String), (String, u32)>,
}

#[async_trait]
impl SnAuthReader for StaticAuthReader {
    async fn get_user_info(&self, username: &str) -> SnResolverResult<Option<SNUserInfo>> {
        Ok(self.users.get(username).cloned())
    }

    async fn get_user_by_domain(&self, domain: &str) -> SnResolverResult<Option<SNUserInfo>> {
        let domain = normalize_host_lossy(domain);
        let binding = self
            .bindings
            .iter()
            .filter(|(zone, _)| dns_name_in_zone(domain.as_str(), zone.as_str()))
            .max_by_key(|(zone, _)| zone.split('.').count());
        let Some((zone, username)) = binding else {
            return Ok(None);
        };
        let mut user = self.users.get(username).cloned();
        if let Some(user) = user.as_mut() {
            user.user_domain = Some(zone.clone());
        }
        Ok(user)
    }

    async fn get_zone_info(&self, username: &str) -> SnResolverResult<Option<ZoneInfo>> {
        Ok(Some(ZoneInfo::default_for(username)))
    }

    async fn get_user_dns_rrset(
        &self,
        name: &str,
        record_type: UserDnsRecordType,
    ) -> SnResolverResult<UserDnsLookup> {
        let rrset = self
            .records
            .get(&(normalize_host_lossy(name), record_type.to_string()))
            .map(|(value, ttl)| UserDnsRrset {
                name: normalize_host_lossy(name),
                record_type,
                ttl: *ttl,
                values: vec![value.clone()],
                revision: 1,
            });
        Ok(UserDnsLookup {
            rrset,
            observed_revision: u64::from(!self.records.is_empty()),
        })
    }

    async fn list_user_dns_changes(
        &self,
        _after_revision: u64,
        _limit: usize,
    ) -> SnResolverResult<UserDnsChangePage> {
        let current_revision = u64::from(!self.records.is_empty());
        Ok(UserDnsChangePage {
            changes: Vec::new(),
            current_revision,
            earliest_available_revision: current_revision.saturating_add(1),
        })
    }
}

struct StaticRelayReader {
    assignment: RelayAssignment,
    ips: Option<[IpAddr; 2]>,
}

#[async_trait]
impl RelayAssignmentReader for StaticRelayReader {
    async fn get_zone_relay(&self, zone: &str) -> SnResolverResult<Option<RelayAssignment>> {
        Ok((zone == self.assignment.zone).then(|| self.assignment.clone()))
    }

    async fn get_relay_node_ips(
        &self,
        relay_id: &str,
    ) -> SnResolverResult<Option<[IpAddr; 2]>> {
        Ok((relay_id == self.assignment.relay_id)
            .then_some(self.ips)
            .flatten())
    }
}

struct FailingDeviceOnlineReader;

#[async_trait]
impl DeviceOnlineReader for FailingDeviceOnlineReader {
    async fn get_device_state_by_name(
        &self,
        _zone: &str,
        _device_name: &str,
    ) -> SnResolverResult<Option<SnDeviceStateView>> {
        Err(SnResolverError::backend(
            "standard A-record resolution must not query device online state",
        ))
    }
}

fn test_relay_assignment(zone: &str) -> RelayAssignment {
    RelayAssignment {
        zone: zone.to_string(),
        relay_id: "relay-test".to_string(),
        relay_sn: "relay-test.example".to_string(),
        state: RelayAssignmentState::Active,
        source: crate::RelayAssignmentSource::Auto,
        reason: Some("test".to_string()),
        generation: 1,
        backup_relay_id: None,
        sticky_until: None,
        lease_expires_at: None,
        migrated_from: None,
        migration_deadline: None,
        source_version: None,
        created_at: 1,
        updated_at: 1,
    }
}

fn relay_dns_test_resolver(ips: Option<[IpAddr; 2]>) -> SnResolver {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json("alice", BNS_DOC_ZONE, json!({"id": "did:bns:alice"})),
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "alice",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:alice-ood",
                        "net_id": "nat"
                    }
                }
            }),
        ),
    );
    SnResolver::new_with_bns(
        SnResolverConfig::new("buckyos.test", None, None, None, Vec::new()),
        Arc::new(StaticAuthReader::default()),
        Arc::new(bns),
    )
    .with_relay_reader(Arc::new(StaticRelayReader {
        assignment: test_relay_assignment("alice"),
        ips,
    }))
}

fn test_user(username: &str, state: UserState, user_domain: Option<&str>) -> SNUserInfo {
    SNUserInfo {
        username: Some(username.to_string()),
        email: None,
        state,
        public_key: "test-key".to_string(),
        activation_code: None,
        zone_config: String::new(),
        self_cert: false,
        user_domain: user_domain.map(ToOwned::to_owned),
        sn_ips: None,
        updated_at: 1,
        relay: None,
    }
}

fn test_resolver_with_bns(bns: StaticBnsReader) -> SnResolver {
    SnResolver::new(
        SnResolverConfig::new(
            "buckyos.test",
            Some("192.0.2.10".parse::<IpAddr>().unwrap()),
            None,
            None,
            Vec::new(),
        ),
        Arc::new(EmptySnAuthReader),
    )
    .with_bns_reader(Arc::new(bns))
}

fn authoritative_test_resolver(bns: StaticBnsReader, auth: StaticAuthReader) -> SnResolver {
    SnResolver::new_with_bns(
        SnResolverConfig::new(
            "BuckyOS.Test.",
            Some("192.0.2.10".parse::<IpAddr>().unwrap()),
            None,
            None,
            Vec::new(),
        ),
        Arc::new(auth),
        Arc::new(bns),
    )
}

fn resolver_without_server_ip() -> SnResolver {
    SnResolver::new(
        SnResolverConfig::new(
            "buckyos.test",
            None,
            Some("boot".to_string()),
            Some("owner".to_string()),
            Vec::new(),
        )
        .with_aliases(vec!["alias.buckyos.test".to_string()]),
        Arc::new(EmptySnAuthReader),
    )
}

#[tokio::test]
async fn self_dns_bootstrap_fields_are_independent_and_empty_values_are_omitted() {
    let cases = [
        (None, None, Vec::new(), Vec::<String>::new()),
        (
            Some(String::new()),
            Some("  ".to_string()),
            vec![String::new(), "  ".to_string()],
            Vec::new(),
        ),
        (
            Some("boot".to_string()),
            None,
            Vec::new(),
            vec!["BOOT=boot;".to_string()],
        ),
        (
            None,
            Some("owner".to_string()),
            Vec::new(),
            vec!["PKX=owner;".to_string()],
        ),
        (
            None,
            None,
            vec!["device".to_string()],
            vec!["DEV=device;".to_string()],
        ),
    ];

    for (boot_jwt, owner_pkx, device_jwts, expected) in cases {
        let resolver = SnResolver::new(
            SnResolverConfig::new(
                "buckyos.test",
                Some("192.0.2.10".parse().unwrap()),
                boot_jwt,
                owner_pkx,
                device_jwts,
            ),
            Arc::new(EmptySnAuthReader),
        );
        let resolution = resolver
            .resolve_dns("sn.buckyos.test", RecordType::TXT)
            .await
            .unwrap();
        assert_eq!(resolution.txt, expected);
    }
}

#[tokio::test]
async fn bootstrap_absence_preserves_bns_and_user_domain_dns_sources() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            // The chain-level asset owner is an EVM address. A complete
            // OwnerDocument must win when constructing the PKX TXT record.
            effective_owner: Some("0x70997970c51812dc3a010c7d01b50e0d17dc79c8".to_string()),
            owner_config: Some(json!({
                "id": "did:bns:alice",
                "verificationMethod": [{
                    "id": "#main_key",
                    "controller": "did:bns:alice",
                    "publicKeyJwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8"
                    }
                }]
            })),
        },
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_BOOT.to_string()),
        BnsDocument::jwt("alice", BNS_DOC_BOOT, "alice-boot"),
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "alice",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:alice-device",
                        "mini_config_jwt": "alice-device-jwt"
                    }
                }
            }),
        ),
    );

    let mut auth = StaticAuthReader::default();
    auth.users.insert(
        "bob".to_string(),
        test_user("bob", UserState::Active, Some("bob.example")),
    );
    auth.bindings
        .push(("bob.example".to_string(), "bob".to_string()));

    auth.records.insert(
        ("www.bob.example".to_string(), "A".to_string()),
        ("198.51.100.20".to_string(), 90),
    );
    auth.records.insert(
        ("www.bob.example".to_string(), "TXT".to_string()),
        ("user-domain-record".to_string(), 90),
    );

    let resolver = authoritative_test_resolver(bns, auth);
    assert!(resolver.config().boot_jwt.is_none());
    assert!(resolver.config().owner_pkx.is_none());
    assert!(resolver.config().device_jwts.is_empty());

    let web3_txt = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::TXT)
        .await
        .unwrap();
    assert!(web3_txt
        .txt
        .iter()
        .any(|value| { value == "PKX=T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8;" }));
    assert!(!web3_txt.txt.iter().any(|value| value.starts_with("PKX=0x")));
    assert!(web3_txt.txt.iter().any(|value| value == "BOOT=alice-boot;"));
    assert!(web3_txt
        .txt
        .iter()
        .any(|value| value == "DEV=alice-device-jwt;"));

    let user_domain_a = resolver
        .resolve_dns("www.bob.example", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        user_domain_a.addresses,
        vec!["198.51.100.20".parse::<IpAddr>().unwrap()]
    );
    let user_domain_txt = resolver
        .resolve_dns("www.bob.example", RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(user_domain_txt.txt, vec!["user-domain-record".to_string()]);
}

#[tokio::test]
async fn missing_server_ip_only_fails_ip_dependent_resolution() {
    let resolver = resolver_without_server_ip();

    let txt = resolver
        .resolve_dns("buckyos.test", RecordType::TXT)
        .await
        .unwrap();
    assert!(txt.txt.iter().any(|value| value == "BOOT=boot;"));

    for hostname in ["buckyos.test", "sn.buckyos.test", "alias.buckyos.test"] {
        for record_type in [RecordType::A, RecordType::AAAA] {
            let error = resolver
                .resolve_dns(hostname, record_type)
                .await
                .unwrap_err();
            assert_eq!(error.kind(), SnResolverErrorKind::BackendUnavailable);
            assert_eq!(error.message(), SN_SERVER_IP_NOT_CONFIGURED);
        }
    }
}

#[tokio::test]
async fn missing_assignment_fails_without_server_ip_fallback() {
    let resolver = resolver_without_server_ip();
    let zone = ZoneResolution {
        input: "testuser".to_string(),
        canonical_name: "testuser".to_string(),
        zone_name: "testuser".to_string(),
        owner: BnsOwner {
            name: "testuser".to_string(),
            effective_owner: None,
            owner_config: None,
        },
        owner_from_auth_db: false,
        zone_doc: ZoneDocument::empty(),
        boot_doc: BootDocument::empty(),
        user_domain: None,
        self_cert: false,
        relay_sn: None,
        source: ZoneResolutionSource::BnsName,
    };

    for net_id in ["nat", "wan"] {
        let device_doc = DeviceMiniDocument {
            zone_name: "testuser".to_string(),
            device_name: "ood1".to_string(),
            did: "did:dev:test-device".to_string(),
            mini_config_jwt: None,
            document: Some(json!({ "net_id": net_id })),
            ttl: None,
            version: None,
        };
        let error = resolver
            .resolve_gateway_addresses(&zone, &device_doc, None)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), SnResolverErrorKind::BackendUnavailable);
        assert_eq!(error.message(), "relay assignment is missing for testuser");
    }
}

#[test]
fn bns_compat_name_extraction() {
    // <name>.web3.<server_host> 与其子域都映射到末级 name。
    assert_eq!(
        bns_compat_name_for("devtests.org", "alice.web3.devtests.org").as_deref(),
        Some("alice")
    );
    assert_eq!(
        bns_compat_name_for("devtests.org", "home.alice.web3.devtests.org").as_deref(),
        Some("alice")
    );
    // web3.<server_host> 本体不是 BNS 兼容域名（属 SN 自身 hostname 域）。
    assert_eq!(
        bns_compat_name_for("devtests.org", "web3.devtests.org"),
        None
    );
    // 其他后缀不误判。
    assert_eq!(
        bns_compat_name_for("devtests.org", "alice.example.com"),
        None
    );
    assert_eq!(
        bns_compat_name_for("devtests.org", "alice.web3.other.org"),
        None
    );
}

#[tokio::test]
async fn authoritative_dns_distinguishes_answer_nodata_nxdomain_and_not_managed() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    let mut auth = StaticAuthReader::default();
    for (record_type, record) in [
        ("A", "192.0.2.11"),
        ("AAAA", "2001:db8::11"),
        ("TXT", "alice-txt"),
    ] {
        auth.records.insert(
            (
                "alice.web3.buckyos.test".to_string(),
                record_type.to_string(),
            ),
            (record.to_string(), 120),
        );
    }
    auth.records.insert(
        ("txt-only.web3.buckyos.test".to_string(), "TXT".to_string()),
        ("only-txt".to_string(), 120),
    );
    let resolver = authoritative_test_resolver(bns, auth);

    for record_type in ["A", "AAAA", "TXT"] {
        match resolver
            .resolve_authoritative_dns_cached("Alice.Web3.BuckyOS.Test.", record_type)
            .await
            .unwrap()
        {
            SnAuthoritativeDnsResult::AuthoritativeAnswer {
                authority,
                resolution,
            } => {
                assert_eq!(authority.zone_apex, "web3.buckyos.test");
                assert_eq!(authority.soa_serial, DEFAULT_AUTH_SOA_SERIAL);
                assert!(dns_resolution_has_rrset(&resolution));
            }
            other => panic!("expected answer for {record_type}, got {other:?}"),
        }
    }

    for record_type in ["HTTPS", "SVCB", "CAA", "MX", "NS", "SOA"] {
        assert!(matches!(
            resolver
                .resolve_authoritative_dns_cached("txt-only.web3.buckyos.test", record_type,)
                .await
                .unwrap(),
            SnAuthoritativeDnsResult::AuthoritativeNoData { .. }
        ));
    }
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("web3.buckyos.test", "A")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeNoData { .. }
    ));

    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("missing.web3.buckyos.test", "MX")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeNxDomain { .. }
    ));
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("alice.web3.other.test", "A")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::NotManaged
    ));
}

#[tokio::test]
async fn authoritative_control_owner_exists_only_while_an_explicit_rrset_exists() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    let resolver_without_record = authoritative_test_resolver(bns, StaticAuthReader::default());
    assert!(matches!(
        resolver_without_record
            .resolve_authoritative_dns_cached("_acme-challenge.alice.web3.buckyos.test", "MX",)
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeNxDomain { .. }
    ));

    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    let mut auth = StaticAuthReader::default();
    auth.records.insert(
        (
            "_acme-challenge.alice.web3.buckyos.test".to_string(),
            "TXT".to_string(),
        ),
        ("challenge".to_string(), 60),
    );
    let resolver_with_record = authoritative_test_resolver(bns, auth);
    assert!(matches!(
        resolver_with_record
            .resolve_authoritative_dns_cached("_acme-challenge.alice.web3.buckyos.test", "MX",)
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeNoData { .. }
    ));
}

#[tokio::test]
async fn authoritative_user_domain_uses_active_longest_suffix_binding() {
    let mut auth = StaticAuthReader::default();
    auth.users.insert(
        "alice".to_string(),
        test_user("alice", UserState::Active, Some("example.com")),
    );
    auth.users.insert(
        "bob".to_string(),
        test_user("bob", UserState::Active, Some("sub.example.com")),
    );
    auth.users.insert(
        "mallory".to_string(),
        test_user("mallory", UserState::Suspended, Some("suspended.test")),
    );
    auth.bindings = vec![
        ("example.com".to_string(), "alice".to_string()),
        ("sub.example.com".to_string(), "bob".to_string()),
        ("suspended.test".to_string(), "mallory".to_string()),
    ];
    let resolver = authoritative_test_resolver(StaticBnsReader::default(), auth);

    match resolver
        .resolve_authoritative_dns_cached("host.sub.example.com", "MX")
        .await
        .unwrap()
    {
        SnAuthoritativeDnsResult::AuthoritativeNoData { authority } => {
            assert_eq!(authority.zone_apex, "sub.example.com");
        }
        other => panic!("expected user-domain NODATA, got {other:?}"),
    }
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("host.suspended.test", "MX")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::NotManaged
    ));
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("notexample.com", "MX")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::NotManaged
    ));
}

#[tokio::test]
async fn authoritative_backend_unavailable_is_not_negative_dns_data() {
    let resolver = authoritative_test_resolver(
        StaticBnsReader {
            unavailable: true,
            ..Default::default()
        },
        StaticAuthReader::default(),
    );
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("alice.web3.buckyos.test", "A")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::TemporaryFailure { .. }
    ));
}

#[test]
fn dns_address_filter_removes_loopback_and_docker_bridge() {
    let mut addresses = Vec::new();
    push_dns_address(&mut addresses, "127.0.0.1".parse().unwrap(), RecordType::A);
    push_dns_address(&mut addresses, "172.17.0.1".parse().unwrap(), RecordType::A);
    push_dns_address(
        &mut addresses,
        "192.168.1.2".parse().unwrap(),
        RecordType::A,
    );
    push_dns_address(
        &mut addresses,
        "192.168.1.2".parse().unwrap(),
        RecordType::A,
    );
    push_dns_address(&mut addresses, "::1".parse().unwrap(), RecordType::AAAA);
    push_dns_address(
        &mut addresses,
        "2001:db8::1".parse().unwrap(),
        RecordType::AAAA,
    );

    assert_eq!(addresses.len(), 2);
    assert!(addresses.contains(&"192.168.1.2".parse::<IpAddr>().unwrap()));
    assert!(addresses.contains(&"2001:db8::1".parse::<IpAddr>().unwrap()));
}

#[test]
fn parses_gateway_device_from_zone_documents() {
    let value = json!({
        "gateway": { "device_name": "gw1", "ips": ["8.8.8.8", "172.18.0.1"] }
    });
    assert_eq!(find_gateway_device_name(&value).as_deref(), Some("gw1"));
    assert_eq!(
        find_gateway_ips(&value),
        vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
    );

    let value = json!({ "oods": ["ood2.testuser"] });
    assert_eq!(find_gateway_device_name(&value).as_deref(), Some("ood2"));
}

#[test]
fn gateway_device_names_exclude_ood_network_annotations() {
    for description in [
        "ood1@wan_dyn",
        "ood1:192.0.2.20@wan",
        "ood1:2001:db8::20@wan",
        "ood1.bob@wan_dyn",
        "#ood1@wan_dyn",
    ] {
        let zone = json!({ "oods": [description] });
        assert_eq!(find_gateway_device_name(&zone).as_deref(), Some("ood1"));
        let zone = json!({ "gateway_devices": [{"name": description}] });
        assert_eq!(find_gateway_device_name(&zone).as_deref(), Some("ood1"));
    }
    let zone = json!({ "oods": ["$archive@lan", "ood1@wan_dyn"] });
    assert_eq!(find_gateway_device_name(&zone).as_deref(), Some("ood1"));
    assert!(find_gateway_device_name(&json!({"oods": ["$archive@lan"]})).is_none());
}

#[tokio::test]
async fn resolves_gateway_from_network_annotated_ood_description() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "bob".to_string(),
        BnsOwner {
            name: "bob".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    bns.documents.insert(("bob".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json("bob", BNS_DOC_ZONE, json!({
            "id": "did:bns:bob",
            "oods": ["ood1@wan_dyn"],
            "mini_device_jwts": {"ood1": compact_test_jwt(&json!({"n": "ood1", "x": "bob-key"}))}
        })));
    let resolver = test_resolver_with_bns(bns).with_relay_reader(
        Arc::new(StaticRelayReader {
            assignment: test_relay_assignment("bob"),
            ips: Some([
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "198.51.100.20".parse::<IpAddr>().unwrap(),
            ]),
        }),
    );
    let gateway = resolver
        .resolve_gateway_by_hostname("bob.web3.buckyos.test")
        .await
        .unwrap();
    assert_eq!(gateway.gateway_device_name, "ood1");
    assert_eq!(gateway.device_doc.device_name, "ood1");
    assert_eq!(gateway.gateway_did, "did:dev:bob-key");
    assert_eq!(gateway.gateway_scoped_did, "did:bns:ood1.bob");
}

#[tokio::test]
async fn gateway_relay_target_preserves_custom_zone_identity() {
    for use_boot_identity in [false, true] {
        let mut bns = StaticBnsReader::default();
        let mut auth = StaticAuthReader::default();
        auth.users.insert(
            "charlie".to_string(),
            test_user("charlie", UserState::Active, Some("charlie.me")),
        );
        auth.bindings
            .push(("charlie.me".to_string(), "charlie".to_string()));
        let mut zone = json!({
            "oods": ["ood1@portmap"],
            "mini_device_jwts": {"ood1": compact_test_jwt(&json!({"n": "ood1", "x": "charlie-key"}))}
        });
        if use_boot_identity {
            bns.documents.insert(
                ("charlie".to_string(), BNS_DOC_BOOT.to_string()),
                BnsDocument::json("charlie", BNS_DOC_BOOT, json!({"id": "did:web:charlie.me"})),
            );
        } else {
            zone["id"] = json!("did:web:charlie.me");
        }
        bns.documents.insert(
            ("charlie".to_string(), BNS_DOC_ZONE.to_string()),
            BnsDocument::json("charlie", BNS_DOC_ZONE, zone),
        );
        let resolver = authoritative_test_resolver(bns, auth).with_relay_reader(Arc::new(
            StaticRelayReader {
                assignment: test_relay_assignment("charlie"),
                ips: Some([
                    "192.0.2.10".parse().unwrap(),
                    "198.51.100.20".parse().unwrap(),
                ]),
            },
        ));
        // Both the custom domain and the SN alias must address the same Zone.
        for host in ["charlie.me", "charlie.web3.buckyos.test"] {
            let gateway = resolver.resolve_gateway_by_hostname(host).await.unwrap();
            assert_eq!(gateway.gateway_did, "did:dev:charlie-key");
            assert_eq!(gateway.gateway_scoped_did, "did:web:ood1.charlie.me");
            assert_eq!(
                DID::from_str(&gateway.gateway_scoped_did)
                    .unwrap()
                    .to_host_name(),
                "ood1.charlie.me"
            );
        }
    }
}

#[tokio::test]
async fn gateway_relay_target_rejects_missing_or_invalid_zone_identity() {
    let invalid_ids = [
        None,
        Some(Value::Null),
        Some(json!(42)),
        Some(json!("charlie.me")),
        Some(json!("did")),
        Some(json!("did:web:")),
        Some(json!("did:web:charlie.me#key")),
        Some(json!("did:web:charlie me")),
        Some(json!("did:web:charlie.me:path")),
        Some(json!("did:key:unsupported")),
    ];
    for in_boot_document in [false, true] {
        for invalid_id in &invalid_ids {
            let mut bns = StaticBnsReader::default();
            bns.owners.insert(
                "charlie".to_string(),
                BnsOwner {
                    name: "charlie".to_string(),
                    effective_owner: None,
                    owner_config: None,
                },
            );
            let mut document = json!({});
            if let Some(id) = invalid_id {
                document["id"] = id.clone();
            }
            let doc_type = if in_boot_document {
                BNS_DOC_BOOT
            } else {
                BNS_DOC_ZONE
            };
            bns.documents.insert(
                ("charlie".to_string(), doc_type.to_string()),
                BnsDocument::json("charlie", doc_type, document),
            );
            if !in_boot_document && invalid_id.is_some() {
                bns.documents.insert(
                    ("charlie".to_string(), BNS_DOC_BOOT.to_string()),
                    BnsDocument::json(
                        "charlie",
                        BNS_DOC_BOOT,
                        json!({"id": "did:web:charlie.me"}),
                    ),
                );
            }
            // Even a scoped device DID must not substitute for missing or
            // malformed authoritative Zone identity.
            bns.documents.insert(
                ("charlie".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
                BnsDocument::json(
                    "charlie",
                    BNS_DOC_DEVICE_MINI,
                    json!({"devices": {"ood1": {
                        "did": "did:web:ood1.charlie.me",
                        "net_id": "wan_dyn",
                        "all_ip": ["192.0.2.40"]
                    }}}),
                ),
            );
            let error = test_resolver_with_bns(bns)
                .resolve_gateway_by_hostname("charlie.web3.buckyos.test")
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error.kind(),
                    SnResolverErrorKind::InvalidDid | SnResolverErrorKind::UnsupportedDidMethod
                ),
                "{invalid_id:?}: {error}"
            );
        }
    }
}

#[test]
fn signed_device_net_id_controls_sn_relay_requirement() {
    let device = |net_id: Option<&str>| DeviceMiniDocument {
        zone_name: "testuser".to_string(),
        device_name: "ood1".to_string(),
        did: "did:dev:test-device".to_string(),
        mini_config_jwt: None,
        document: net_id.map(|net_id| json!({ "net_id": net_id })),
        ttl: None,
        version: None,
    };

    assert!(device_document_requires_sn_relay(&device(Some("nat"))));
    assert!(!device_document_requires_sn_relay(&device(Some("portmap"))));
    assert!(!device_document_requires_sn_relay(&device(Some("wan"))));
    assert!(!device_document_requires_sn_relay(&device(Some("wan_dyn"))));
    assert!(device_document_requires_sn_relay(&device(Some(""))));
    assert!(device_document_requires_sn_relay(&device(None)));
}

#[tokio::test]
async fn unknown_topology_includes_assigned_relay_even_when_online_state_looks_wan() {
    let resolver = test_resolver_with_bns(StaticBnsReader::default()).with_relay_reader(
        Arc::new(StaticRelayReader {
            assignment: test_relay_assignment("testuser"),
            ips: Some([
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "198.51.100.20".parse::<IpAddr>().unwrap(),
            ]),
        }),
    );
    let zone = ZoneResolution {
        input: "testuser.web3.buckyos.test".to_string(),
        canonical_name: "testuser".to_string(),
        zone_name: "testuser".to_string(),
        owner: BnsOwner {
            name: "testuser".to_string(),
            effective_owner: None,
            owner_config: None,
        },
        owner_from_auth_db: false,
        zone_doc: ZoneDocument::empty(),
        boot_doc: BootDocument::empty(),
        user_domain: None,
        self_cert: false,
        relay_sn: None,
        source: ZoneResolutionSource::BnsName,
    };
    let device_doc = DeviceMiniDocument {
        zone_name: "testuser".to_string(),
        device_name: "ood1".to_string(),
        did: "did:dev:test-device".to_string(),
        mini_config_jwt: None,
        document: Some(json!({
            "all_ip": ["2600:1700:1150:9440::49", "192.168.1.143"]
        })),
        ttl: None,
        version: None,
    };
    let online = SnDeviceStateView {
        did: device_doc.did.clone(),
        zone: zone.zone_name.clone(),
        device_name: device_doc.device_name.clone(),
        device_role: crate::SnDeviceRole::Ood,
        state: crate::SnDeviceState::Online,
        public_ips: vec!["2600:1700:1150:9440::49".to_string()],
        private_ips: vec!["192.168.1.143".to_string()],
        active_endpoints: Vec::new(),
        preferred_endpoint: None,
        nat_type: crate::SnNatType::Unknown,
        is_wan_device: true,
        last_seen_at: None,
        expires_at: None,
    };

    let addresses = resolver
        .resolve_gateway_addresses(&zone, &device_doc, Some(&online))
        .await
        .unwrap();

    assert!(addresses.contains(&"192.0.2.10".parse::<IpAddr>().unwrap()));
    assert!(addresses.contains(&"198.51.100.20".parse::<IpAddr>().unwrap()));
    assert!(addresses.contains(&"2600:1700:1150:9440::49".parse::<IpAddr>().unwrap()));
}

#[tokio::test]
async fn nat_zone_a_dns_ignores_device_addresses_and_returns_one_relay_ipv4() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "alice",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:alice-ood",
                        "net_id": "nat",
                        "all_ip": ["192.168.1.143"]
                    }
                }
            }),
        ),
    );
    let resolver = SnResolver::new_with_bns(
        SnResolverConfig::new("buckyos.test", None, None, None, Vec::new()),
        Arc::new(StaticAuthReader::default()),
        Arc::new(bns),
    )
    .with_relay_reader(Arc::new(StaticRelayReader {
        assignment: test_relay_assignment("alice"),
        ips: Some([
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "198.51.100.20".parse::<IpAddr>().unwrap(),
        ]),
    }));

    let resolution = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        resolution.addresses,
        ["192.0.2.10"]
            .into_iter()
            .map(|ip| ip.parse::<IpAddr>().unwrap())
            .collect::<Vec<_>>()
    );
    assert_eq!(resolution.source, DnsResolutionSource::RelayAssignment);
}

#[tokio::test]
async fn standard_a_dns_does_not_read_wan_device_document_or_online_addresses() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "alice",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:alice-ood",
                        "net_id": "wan",
                        "all_ip": ["203.0.113.30"]
                    }
                }
            }),
        ),
    );
    let resolver = SnResolver::new_with_bns(
        SnResolverConfig::new("buckyos.test", None, None, None, Vec::new()),
        Arc::new(StaticAuthReader::default()),
        Arc::new(bns),
    )
    .with_device_online_reader(Arc::new(FailingDeviceOnlineReader))
    .with_relay_reader(Arc::new(StaticRelayReader {
        assignment: test_relay_assignment("alice"),
        ips: Some([
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "198.51.100.20".parse::<IpAddr>().unwrap(),
        ]),
    }));

    let resolution = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap();

    assert_eq!(
        resolution.addresses,
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
}

struct FixedDeviceOnlineReader(SnDeviceStateView);

#[async_trait]
impl DeviceOnlineReader for FixedDeviceOnlineReader {
    async fn get_device_state_by_name(
        &self,
        _zone: &str,
        _device_name: &str,
    ) -> SnResolverResult<Option<SnDeviceStateView>> {
        Ok(Some(self.0.clone()))
    }
}

#[tokio::test]
async fn standard_a_dns_publishes_reported_dynamic_and_mapped_addresses() {
    for network in ["wan_dyn", "portmap", "nat", ""] {
        for reported_ipv4 in [true, false] {
            let mut bns = StaticBnsReader::default();
            bns.owners.insert(
                "alice".to_string(),
                BnsOwner {
                    name: "alice".to_string(),
                    effective_owner: None,
                    owner_config: None,
                },
            );
            bns.documents.insert(
                ("alice".to_string(), BNS_DOC_ZONE.to_string()),
                BnsDocument::json("alice", BNS_DOC_ZONE, json!({"id": "did:bns:alice"})),
            );
            bns.documents.insert(
                ("alice".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
                BnsDocument::json(
                    "alice",
                    BNS_DOC_DEVICE_MINI,
                    json!({"devices": {"ood1": {
                        "did": "did:dev:alice-ood", "net_id": network,
                    }}}),
                ),
            );
            let online = SnDeviceStateView {
                did: "did:dev:alice-ood".to_string(),
                zone: "alice".to_string(),
                device_name: "ood1".to_string(),
                device_role: crate::SnDeviceRole::Ood,
                state: crate::SnDeviceState::Online,
                public_ips: if reported_ipv4 {
                    vec!["203.0.113.30".to_string(), "203.0.113.31".to_string()]
                } else {
                    vec![]
                },
                private_ips: vec![],
                active_endpoints: vec![],
                preferred_endpoint: None,
                nat_type: crate::SnNatType::Unknown,
                is_wan_device: true,
                last_seen_at: None,
                expires_at: None,
            };
            let resolver = test_resolver_with_bns(bns)
                .with_device_online_reader(Arc::new(FixedDeviceOnlineReader(online)))
                .with_relay_reader(Arc::new(StaticRelayReader {
                    assignment: test_relay_assignment("alice"),
                    ips: Some([
                        "192.0.2.10".parse().unwrap(),
                        "198.51.100.20".parse().unwrap(),
                    ]),
                }));
            let resolution = resolver
                .resolve_dns("alice.web3.buckyos.test", RecordType::A)
                .await
                .unwrap();
            let direct = matches!(network, "wan_dyn" | "portmap") && reported_ipv4;
            assert_eq!(
                resolution.addresses,
                vec![
                    if direct { "203.0.113.30" } else { "192.0.2.10" }
                        .parse::<IpAddr>()
                        .unwrap()
                ],
                "{network} / reported={reported_ipv4}"
            );
            assert_eq!(
                resolution.source,
                if direct {
                    DnsResolutionSource::DeviceOnlineInfo
                } else {
                    DnsResolutionSource::RelayAssignment
                }
            );
            if direct {
                let gateway = resolver
                    .resolve_gateway_by_hostname("alice.web3.buckyos.test")
                    .await
                    .unwrap();
                assert!(!gateway.addresses.contains(&"192.0.2.10".parse().unwrap()));
            }
        }
    }
}

#[tokio::test]
async fn standard_a_dns_uses_only_first_explicit_gateway_ipv4() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("alice".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "alice",
            BNS_DOC_ZONE,
            json!({
                "gateway_ips": [
                    "198.51.100.30",
                    "198.51.100.31",
                    "2001:db8::30"
                ]
            }),
        ),
    );
    let resolver = SnResolver::new_with_bns(
        SnResolverConfig::new("buckyos.test", None, None, None, Vec::new()),
        Arc::new(StaticAuthReader::default()),
        Arc::new(bns),
    );

    let a = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        a.addresses,
        vec!["198.51.100.30".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(a.source, DnsResolutionSource::BnsDocument);

    let aaaa = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::AAAA)
        .await
        .unwrap();
    assert_eq!(
        aaaa.addresses,
        vec!["2001:db8::30".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn explicit_a_rrset_returns_one_address_while_aaaa_keeps_existing_behavior() {
    let a_rrset = UserDnsRrset {
        name: "www.example.test".to_string(),
        record_type: UserDnsRecordType::A,
        ttl: 60,
        values: vec!["198.51.100.40".to_string(), "198.51.100.41".to_string()],
        revision: 1,
    };
    let a = explicit_dns_rrset("www.example.test", RecordType::A, &a_rrset).unwrap();
    assert_eq!(
        a.addresses,
        vec!["198.51.100.40".parse::<IpAddr>().unwrap()]
    );

    let aaaa_rrset = UserDnsRrset {
        name: "www.example.test".to_string(),
        record_type: UserDnsRecordType::Aaaa,
        ttl: 60,
        values: vec!["2001:db8::40".to_string(), "2001:db8::41".to_string()],
        revision: 1,
    };
    let aaaa = explicit_dns_rrset("www.example.test", RecordType::AAAA, &aaaa_rrset).unwrap();
    assert_eq!(
        aaaa.addresses,
        ["2001:db8::40", "2001:db8::41"]
            .into_iter()
            .map(|ip| ip.parse::<IpAddr>().unwrap())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn dns_uses_assigned_relay_when_gateway_device_document_is_missing() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: None,
            owner_config: None,
        },
    );
    let resolver = SnResolver::new_with_bns(
        SnResolverConfig::new("buckyos.test", None, None, None, Vec::new()),
        Arc::new(StaticAuthReader::default()),
        Arc::new(bns),
    )
    .with_relay_reader(Arc::new(StaticRelayReader {
        assignment: test_relay_assignment("alice"),
        ips: Some([
            "192.0.2.10".parse::<IpAddr>().unwrap(),
            "198.51.100.20".parse::<IpAddr>().unwrap(),
        ]),
    }));

    let gateway_error = resolver
        .resolve_gateway_by_hostname("alice.web3.buckyos.test")
        .await
        .unwrap_err();
    assert_eq!(gateway_error.kind(), SnResolverErrorKind::DeviceNotFound);

    let resolution = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(
        resolution.addresses,
        ["192.0.2.10"]
            .into_iter()
            .map(|ip| ip.parse::<IpAddr>().unwrap())
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn wan_device_with_direct_address_does_not_require_relay_assignment() {
    let resolver = test_resolver_with_bns(StaticBnsReader::default());
    let zone = ZoneResolution {
        input: "testuser.web3.buckyos.test".to_string(),
        canonical_name: "testuser".to_string(),
        zone_name: "testuser".to_string(),
        owner: BnsOwner {
            name: "testuser".to_string(),
            effective_owner: None,
            owner_config: None,
        },
        owner_from_auth_db: false,
        zone_doc: ZoneDocument::empty(),
        boot_doc: BootDocument::empty(),
        user_domain: None,
        self_cert: false,
        relay_sn: None,
        source: ZoneResolutionSource::BnsName,
    };
    let device_doc = DeviceMiniDocument {
        zone_name: "testuser".to_string(),
        device_name: "ood1".to_string(),
        did: "did:dev:test-device".to_string(),
        mini_config_jwt: None,
        document: Some(json!({
            "net_id": "wan",
            "all_ip": ["198.51.100.30"]
        })),
        ttl: None,
        version: None,
    };

    let addresses = resolver
        .resolve_gateway_addresses(&zone, &device_doc, None)
        .await
        .unwrap();

    assert_eq!(addresses, vec!["198.51.100.30".parse::<IpAddr>().unwrap()]);
}

#[tokio::test]
async fn relay_dns_filters_two_typed_addresses_by_query_family() {
    let cases = [
        (
            [
                "192.0.2.10".parse().unwrap(),
                "198.51.100.20".parse().unwrap(),
            ],
            vec!["192.0.2.10"],
            Vec::<&str>::new(),
        ),
        (
            [
                "192.0.2.11".parse().unwrap(),
                "2001:db8::11".parse().unwrap(),
            ],
            vec!["192.0.2.11"],
            vec!["2001:db8::11"],
        ),
        (
            [
                "2001:db8::12".parse().unwrap(),
                "2001:db8::13".parse().unwrap(),
            ],
            Vec::<&str>::new(),
            vec!["2001:db8::12", "2001:db8::13"],
        ),
    ];

    for (ips, expected_a, expected_aaaa) in cases {
        let resolver = relay_dns_test_resolver(Some(ips));
        let a = resolver
            .resolve_dns("alice.web3.buckyos.test", RecordType::A)
            .await
            .unwrap();
        let aaaa = resolver
            .resolve_dns("alice.web3.buckyos.test", RecordType::AAAA)
            .await
            .unwrap();
        assert_eq!(
            a.addresses,
            expected_a
                .into_iter()
                .map(|ip| ip.parse::<IpAddr>().unwrap())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            aaaa.addresses,
            expected_aaaa
                .into_iter()
                .map(|ip| ip.parse::<IpAddr>().unwrap())
                .collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn relay_dns_unknown_node_is_backend_failure_without_fallback() {
    let resolver = relay_dns_test_resolver(None);
    let error = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), SnResolverErrorKind::BackendUnavailable);
    assert!(error.message().contains("unknown node relay-test"));
    assert!(!error.message().contains(SN_SERVER_IP_NOT_CONFIGURED));
}

#[tokio::test]
async fn relay_dns_missing_family_is_authoritative_nodata() {
    let resolver = relay_dns_test_resolver(Some([
        "2001:db8::20".parse().unwrap(),
        "2001:db8::21".parse().unwrap(),
    ]));
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("alice.web3.buckyos.test", "A")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeNoData { .. }
    ));
    assert!(matches!(
        resolver
            .resolve_authoritative_dns_cached("alice.web3.buckyos.test", "AAAA")
            .await
            .unwrap(),
        SnAuthoritativeDnsResult::AuthoritativeAnswer { .. }
    ));
}

#[tokio::test]
async fn relay_dns_keeps_ipv4_mapped_ipv6_in_aaaa_and_deduplicates() {
    let mapped: IpAddr = "::ffff:192.0.2.44".parse().unwrap();
    let resolver = relay_dns_test_resolver(Some([mapped, mapped]));
    let a = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::A)
        .await
        .unwrap();
    let aaaa = resolver
        .resolve_dns("alice.web3.buckyos.test", RecordType::AAAA)
        .await
        .unwrap();
    assert!(a.addresses.is_empty());
    assert_eq!(aaaa.addresses, vec![mapped]);
}

#[tokio::test]
async fn auth_db_relay_map_cache_refreshes_after_revision_change() {
    use crate::{RelayNodeAddressUpdate, RelayNodeRegistration, SnAuthDB, SqliteSnAuthDB};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("auth.sqlite3");
    let db = SqliteSnAuthDB::new_by_path(path.to_string_lossy().as_ref())
        .await
        .unwrap();
    db.initialize_database().await.unwrap();
    db.register_relay_node(RelayNodeRegistration {
        relay_id: "relay-a".to_string(),
        relay_sn: "relay-a.example".to_string(),
        ips: [
            "192.0.2.30".parse().unwrap(),
            "2001:db8::30".parse().unwrap(),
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
    })
    .await
    .unwrap();
    let db: SnAuthDBRef = Arc::new(db);
    let reader = SnAuthDbRelayResolverReader::new(db.clone()).with_cache_ttl(Duration::ZERO);
    assert_eq!(
        reader.get_relay_node_ips("relay-a").await.unwrap(),
        Some([
            "192.0.2.30".parse().unwrap(),
            "2001:db8::30".parse().unwrap()
        ])
    );

    let updated = [
        "198.51.100.31".parse().unwrap(),
        "2001:db8::31".parse().unwrap(),
    ];
    db.update_relay_node_addresses(RelayNodeAddressUpdate {
        relay_id: "relay-a".to_string(),
        ips: updated,
    })
    .await
    .unwrap();
    assert_eq!(
        reader.get_relay_node_ips("relay-a").await.unwrap(),
        Some(updated)
    );
}

#[test]
fn parses_boot_jwt_from_zone_document() {
    let value = json!({ "boot_jwt": " inline-boot " });
    assert_eq!(find_boot_jwt(&value).as_deref(), Some("inline-boot"));

    let value = json!({ "boot": { "boot_config_jwt": "nested-boot" } });
    assert_eq!(find_boot_jwt(&value).as_deref(), Some("nested-boot"));

    let value = json!({ "zone_config_jwt": "wrapped-boot" });
    assert_eq!(find_boot_jwt(&value).as_deref(), Some("wrapped-boot"));

    let value = json!({ "boot": "legacy-boot" });
    assert_eq!(find_boot_jwt(&value).as_deref(), Some("legacy-boot"));
}

#[test]
fn parses_device_mini_doc_from_aggregate() {
    let doc = BnsDocument::json(
        "testuser",
        BNS_DOC_DEVICE_MINI,
        json!({
            "devices": {
                "gw1": {
                    "did": "did:dev:abc",
                    "mini_config_jwt": "jwt"
                }
            }
        }),
    );

    let device = device_mini_doc_from_aggregate("testuser", "gw1", &doc).unwrap();
    assert_eq!(device.device_name, "gw1");
    assert_eq!(device.did, "did:dev:abc");
    assert_eq!(device.mini_config_jwt.as_deref(), Some("jwt"));
}

#[test]
fn parses_full_devices_and_mini_jwts_as_distinct_zone_fields() {
    let mini_jwt = compact_test_jwt(&json!({ "n": "gw1", "x": "abc" }));
    let doc = BnsDocument::json(
        "testuser",
        BNS_DOC_ZONE,
        json!({
            "devices": {
                "gw1": {
                    "id": "did:bns:gw1.testuser",
                    "name": "gw1"
                }
            },
            "mini_device_jwts": {
                "gw1": mini_jwt
            },
            "device_mini_doc": {
                "devices": {
                    "mini-only": {
                        "x": "must-not-enter-full-device-map"
                    }
                }
            }
        }),
    );

    let zone_doc = ZoneDocument::from_bns_document(&doc);
    assert_eq!(zone_doc.devices["gw1"]["id"], "did:bns:gw1.testuser");
    assert!(!zone_doc.devices.contains_key("mini-only"));
    let device = device_doc_from_mini_jwt_map(
        "testuser",
        "gw1",
        &zone_doc.mini_device_jwts,
        zone_doc.ttl,
        zone_doc.version,
    )
    .unwrap();

    assert_eq!(device.device_name, "gw1");
    assert_eq!(device.did, "did:dev:abc");
    assert_eq!(
        device.mini_config_jwt.as_deref(),
        zone_doc.mini_device_jwts.get("gw1").map(String::as_str)
    );
}

#[test]
fn parses_canonical_zone_document_device_and_mini_jwt_fields() {
    let doc = BnsDocument::json(
        "testuser",
        BNS_DOC_ZONE,
        json!({
            "devices": {
                "ood1": {
                    "id": "did:dev:canonical",
                    "name": "ood1"
                }
            },
            "mini_device_jwts": {
                "ood1": "canonical-mini-jwt"
            }
        }),
    );

    let zone_doc = ZoneDocument::from_bns_document(&doc);
    assert_eq!(zone_doc.devices["ood1"]["id"], "did:dev:canonical");
    assert_eq!(
        zone_doc.mini_device_jwts.get("ood1").map(String::as_str),
        Some("canonical-mini-jwt"),
    );
    assert_eq!(
        device_jwts_from_bns_document(&doc),
        vec!["canonical-mini-jwt"]
    );
}

#[tokio::test]
async fn resolves_device_key_did_from_canonical_zone_document_jwt() {
    let device_x = "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8";
    let mini_jwt = compact_test_jwt(&json!({ "n": "ood1", "x": device_x }));
    let payload = json!({
        "boot_jwt": "canonical-boot-jwt",
        "oods": ["ood1"],
        "devices": {
            "ood1": {
                "id": "did:bns:ood1.testuser",
                "name": "ood1",
                "verificationMethod": [{
                    "publicKeyJwk": {
                        "kty": "OKP",
                        "crv": "Ed25519",
                        "x": device_x
                    }
                }]
            }
        },
        "mini_device_jwts": {
            "ood1": mini_jwt
        }
    });
    let zone_jwt = compact_test_jwt(&payload);
    let document = BnsDocument::jwt("testuser", BNS_DOC_ZONE, zone_jwt);
    let zone = ZoneDocument::from_bns_document(&document);
    assert_eq!(zone.boot_jwt.as_deref(), Some("canonical-boot-jwt"));
    assert_eq!(zone.gateway_device_name.as_deref(), Some("ood1"));
    assert_eq!(device_jwts_from_bns_document(&document), vec![mini_jwt]);

    let mut bns = StaticBnsReader::default();
    bns.documents
        .insert(("testuser".to_string(), BNS_DOC_ZONE.to_string()), document);
    let resolver = test_resolver_with_bns(bns);
    assert_eq!(
        resolver
            .resolve_zone_device_did("testuser", "ood1")
            .await
            .unwrap(),
        format!("did:dev:{}", device_x)
    );
}

#[tokio::test]
async fn resolves_device_mini_doc_from_zone_mini_jwt_map() {
    let mini_jwt = compact_test_jwt(&json!({ "n": "ood1", "x": "embedded" }));
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({
                "mini_device_jwts": {
                    "ood1": mini_jwt
                }
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);

    let device = resolver
        .resolve_device_mini_doc("testuser", "ood1", None)
        .await
        .unwrap();

    assert_eq!(device.device_name, "ood1");
    assert_eq!(device.did, "did:dev:embedded");
    assert_eq!(device.mini_config_jwt.as_deref(), Some(mini_jwt.as_str()));
}

#[tokio::test]
async fn embedded_and_standalone_mini_documents_resolve_equivalently() {
    let mini_payload = json!({ "n": "ood1", "x": "abc" });
    let mini_jwt = compact_test_jwt(&mini_payload);

    let mut embedded_bns = StaticBnsReader::default();
    embedded_bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({ "mini_device_jwts": { "ood1": mini_jwt } }),
        ),
    );
    let embedded_resolver = test_resolver_with_bns(embedded_bns);

    let mut standalone_bns = StaticBnsReader::default();
    standalone_bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": mini_payload
                },
                "mini_device_jwts": {
                    "ood1": mini_jwt
                }
            }),
        ),
    );
    let standalone_resolver = test_resolver_with_bns(standalone_bns);

    let embedded = embedded_resolver
        .resolve_device_mini_doc("testuser", "ood1", None)
        .await
        .unwrap();
    let standalone = standalone_resolver
        .resolve_device_mini_doc("testuser", "ood1", None)
        .await
        .unwrap();

    assert_eq!(embedded, standalone);
}

#[tokio::test]
async fn child_device_mini_doc_overrides_aggregate() {
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:aggregate",
                        "source": "aggregate"
                    }
                }
            }),
        ),
    );
    bns.documents.insert(
        ("ood1.testuser".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "ood1.testuser",
            BNS_DOC_DEVICE_MINI,
            json!({
                "x": "child",
                "source": "child"
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);

    let device = resolver
        .resolve_device_mini_doc("testuser", "ood1", None)
        .await
        .unwrap();

    assert_eq!(device.did, "did:dev:child");
    assert_eq!(
        device
            .document
            .as_ref()
            .and_then(|value| value["source"].as_str()),
        Some("child")
    );
}

#[tokio::test]
async fn resolves_bns_zone_document_without_sn_user() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "testuser".to_string(),
        BnsOwner {
            name: "testuser".to_string(),
            effective_owner: Some("owner-key".to_string()),
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({
                "gateway": { "device_name": "ood1" }
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);
    let did = DID::from_str("did:bns:testuser").unwrap();

    let resolved = resolver
        .resolve_did(&did, Some(BNS_DOC_ZONE), None)
        .await
        .unwrap();

    assert_eq!(resolved.source, SnDidDocumentSource::BnsDocument);
    assert_eq!(resolved.doc_type, BNS_DOC_ZONE);
}

#[tokio::test]
async fn resolves_zone_with_embedded_boot_jwt_without_separate_boot_doc() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "testuser".to_string(),
        BnsOwner {
            name: "testuser".to_string(),
            effective_owner: Some("owner-key".to_string()),
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({
                "gateway": { "device_name": "ood1" },
                "boot_jwt": "embedded-boot"
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);

    let resolved = resolver
        .resolve_zone_by_bns_owner(
            "testuser",
            "testuser",
            BnsOwner {
                name: "testuser".to_string(),
                effective_owner: Some("owner-key".to_string()),
                owner_config: None,
            },
            false,
            ZoneResolutionSource::BnsName,
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(resolved.zone_doc.boot_jwt.as_deref(), Some("embedded-boot"));
    assert_eq!(resolved.boot_doc.jwt.as_deref(), Some("embedded-boot"));
}

#[tokio::test]
async fn separate_boot_doc_overrides_embedded_boot_jwt() {
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({ "boot_jwt": "embedded-boot" }),
        ),
    );
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_BOOT.to_string()),
        BnsDocument::json("testuser", BNS_DOC_BOOT, json!({ "boot": "separate-boot" })),
    );
    let resolver = test_resolver_with_bns(bns);

    let resolved = resolver
        .resolve_zone_by_bns_owner(
            "testuser",
            "testuser",
            BnsOwner {
                name: "testuser".to_string(),
                effective_owner: Some("owner-key".to_string()),
                owner_config: None,
            },
            false,
            ZoneResolutionSource::BnsName,
            None,
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        resolved.boot_doc.raw,
        Some(json!({ "boot": "separate-boot" }))
    );
    assert_eq!(resolved.boot_doc.jwt, None);
}

#[tokio::test]
async fn resolves_bns_device_document_without_sn_user() {
    let device_document = json!({
        "id": "did:bns:ood1.testuser",
        "owner": "did:bns:testuser",
        "iat": 42,
        "exp": 253_402_300_799_u64,
        "name": "ood1",
        "verificationMethod": [{
            "id": "#main_key",
            "controller": "did:bns:ood1.testuser",
            "type": "Ed25519VerificationKey2020",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "abc"
            }
        }]
    });
    let device_jwt = compact_test_jwt(&device_document);
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "testuser".to_string(),
        BnsOwner {
            name: "testuser".to_string(),
            effective_owner: Some("owner-key".to_string()),
            owner_config: None,
        },
    );
    bns.documents.insert(
        ("testuser".to_string(), "ood1".to_string()),
        BnsDocument::jwt("testuser", "ood1", device_jwt.clone()),
    );
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "id": "did:bns:ood1.testuser",
                        "owner": "did:bns:testuser",
                        "device_type": "ood",
                        "name": "ood1",
                        "verificationMethod": [{
                            "id": "#main_key",
                            "controller": "did:bns:ood1.testuser",
                            "type": "Ed25519VerificationKey2020",
                            "publicKeyJwk": {
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "x": "abc"
                            }
                        }]
                    }
                },
                "mini_device_jwts": {
                    "ood1": "mini-jwt"
                }
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);
    let did = DID::from_str("did:bns:testuser").unwrap();

    let resolved = resolver
        .resolve_did(&did, Some("ood1"), None)
        .await
        .unwrap();

    assert_eq!(resolved.source, SnDidDocumentSource::BnsDocument);
    assert_eq!(resolved.doc_type, "ood1");
    assert_eq!(resolved.document, EncodedDocument::Jwt(device_jwt.clone()));

    let device_did = DID::from_str("did:bns:ood1.testuser").unwrap();
    let resolved = resolver
        .resolve_did(&device_did, Some("device"), None)
        .await
        .unwrap();
    assert_eq!(resolved.source, SnDidDocumentSource::BnsDocument);
    assert_eq!(resolved.doc_type, "device");
    assert_eq!(resolved.document, EncodedDocument::Jwt(device_jwt));
}

#[tokio::test]
async fn device_document_resolution_never_falls_back_to_device_mini_document() {
    let mini_jwt = compact_test_jwt(&json!({ "n": "ood1", "x": "mini-key" }));
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_ZONE.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_ZONE,
            json!({ "mini_device_jwts": { "ood1": mini_jwt } }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);

    let root_did = DID::from_str("did:bns:testuser").unwrap();
    let root_error = resolver
        .resolve_did(&root_did, Some("ood1"), None)
        .await
        .unwrap_err();
    assert_eq!(root_error.kind(), SnResolverErrorKind::DocumentNotFound);

    let device_did = DID::from_str("did:bns:ood1.testuser").unwrap();
    let child_error = resolver
        .resolve_did(&device_did, Some("device"), None)
        .await
        .unwrap_err();
    assert_eq!(child_error.kind(), SnResolverErrorKind::DocumentNotFound);

    let mini = resolver
        .resolve_did(&device_did, Some(BNS_DOC_DEVICE_MINI), None)
        .await
        .unwrap();
    assert_eq!(mini.source, SnDidDocumentSource::DeviceMiniDocument);
}

#[tokio::test]
async fn bns_static_device_document_does_not_impersonate_online_state() {
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("testuser".to_string(), BNS_DOC_DEVICE_MINI.to_string()),
        BnsDocument::json(
            "testuser",
            BNS_DOC_DEVICE_MINI,
            json!({
                "devices": {
                    "ood1": {
                        "did": "did:dev:abc",
                        "mini_config_jwt": "jwt"
                    }
                }
            }),
        ),
    );
    let resolver = test_resolver_with_bns(bns);
    let did = DID::from_str("did:bns:ood1.testuser").unwrap();

    let error = resolver
        .resolve_did(&did, Some("info"), None)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), SnResolverErrorKind::DeviceNotFound);
    assert!(error.to_string().contains("online device"));
}
