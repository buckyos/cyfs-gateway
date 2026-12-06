use super::*;
use crate::sn_resolver::{
    BnsDocument, BnsDocumentReader, BnsOwner, BootDocument, SnAuthReader, SnResolver,
    SnResolverConfig, ZoneDocument,
};
use crate::ZoneInfo;
use std::collections::HashMap;

const OWNER_X: &str = "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8";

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
struct StaticAuthReader {
    users: HashMap<String, SNUserInfo>,
    fail: bool,
}

#[async_trait]
impl SnAuthReader for StaticAuthReader {
    async fn get_user_info(&self, username: &str) -> SnResolverResult<Option<SNUserInfo>> {
        if self.fail {
            return Err(SnResolverError::backend("AuthDB unavailable (test)"));
        }
        Ok(self.users.get(username).cloned())
    }

    async fn get_user_by_domain(&self, domain: &str) -> SnResolverResult<Option<SNUserInfo>> {
        if self.fail {
            return Err(SnResolverError::backend("AuthDB unavailable (test)"));
        }
        Ok(self
            .users
            .values()
            .filter(|user| {
                user.user_domain.as_deref().is_some_and(|user_domain| {
                    domain == user_domain
                        || domain.ends_with(format!(".{}", user_domain).as_str())
                })
            })
            .max_by_key(|user| {
                user.user_domain
                    .as_deref()
                    .map(str::len)
                    .unwrap_or_default()
            })
            .cloned())
    }

    async fn get_zone_info(&self, username: &str) -> SnResolverResult<Option<ZoneInfo>> {
        if self.fail {
            return Err(SnResolverError::backend("AuthDB unavailable (test)"));
        }
        Ok(Some(ZoneInfo::default_for(username)))
    }
}

#[derive(Default)]
struct StaticBnsReader {
    owners: HashMap<String, BnsOwner>,
    documents: HashMap<(String, String), BnsDocument>,
}

#[async_trait]
impl BnsDocumentReader for StaticBnsReader {
    async fn resolve_owner(&self, name: &str) -> SnResolverResult<Option<BnsOwner>> {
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

fn auth_user(username: &str, state: UserState, public_key: &str) -> SNUserInfo {
    SNUserInfo {
        username: Some(username.to_string()),
        email: None,
        state,
        public_key: public_key.to_string(),
        activation_code: None,
        zone_config: String::new(),
        self_cert: false,
        user_domain: None,
        sn_ips: None,
        updated_at: 7,
        relay: None,
    }
}

fn auth_db_owner_key() -> String {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": OWNER_X,
    })
    .to_string()
}

fn resolver_with_users(users: Vec<SNUserInfo>) -> SnResolverBackedDidResolver {
    resolver_with_users_and_bns(users, StaticBnsReader::default())
}

fn resolver_with_users_and_bns(
    users: Vec<SNUserInfo>,
    bns: StaticBnsReader,
) -> SnResolverBackedDidResolver {
    let auth = Arc::new(StaticAuthReader {
        users: users
            .into_iter()
            .map(|user| (user.username.clone().unwrap(), user))
            .collect(),
        fail: false,
    });
    let resolver = Arc::new(SnResolver::new_with_bns(
        SnResolverConfig::new("sn.test", None, None, None, Vec::new()),
        auth.clone(),
        Arc::new(bns),
    ));
    SnResolverBackedDidResolver::new(resolver, auth, "sn.test")
}

fn empty_zone_document() -> ZoneDocument {
    ZoneDocument {
        raw: None,
        jwt: None,
        boot_jwt: None,
        devices: HashMap::new(),
        mini_device_jwts: HashMap::new(),
        gateway_device_name: None,
        gateway_ips: Vec::new(),
        ttl: None,
        version: None,
    }
}

fn empty_boot_document() -> BootDocument {
    BootDocument {
        raw: None,
        jwt: None,
        gateway_device_name: None,
        ttl: None,
        version: None,
    }
}

#[test]
fn rewrites_web_device_document_identity_and_keeps_canonical_device_did() {
    let mut document = EncodedDocument::JsonLd(json!({
        "id": "did:dev:abc",
        "zone_did": "did:bns:alice",
        "name": "ood1"
    }));

    rewrite_web_document_identity(
        &mut document,
        "did:web:ood1.example.com",
        "did:web:example.com",
        "did:bns:alice",
        Some("ood1"),
    );

    let value = document.to_json_value().unwrap();
    assert_eq!(value["id"], "did:web:ood1.example.com");
    assert_eq!(value["did"], "did:dev:abc");
    assert_eq!(value["canonical_did"], "did:dev:abc");
    assert_eq!(value["owner"], "did:web:example.com");
    assert_eq!(value["zone_did"], "did:web:example.com");
    assert_eq!(value["buckyos"]["canonicalZone"], "did:bns:alice");
}

#[test]
fn preserves_matching_web_device_document_for_authority_membership() {
    let expected = json!({
        "id": "did:web:ood1.example.com",
        "owner": "did:bns:alice",
        "device_type": "ood",
        "name": "ood1",
        "verificationMethod": [{
            "id": "#main_key",
            "controller": "did:web:ood1.example.com",
            "type": "Ed25519VerificationKey2020",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": "abc"
            }
        }]
    });
    let mut document = EncodedDocument::JsonLd(expected.clone());

    rewrite_web_document_identity(
        &mut document,
        "did:web:ood1.example.com",
        "did:web:example.com",
        "did:bns:alice",
        Some("ood1"),
    );

    assert_eq!(document.clone().to_json_value().unwrap(), expected);
    assert_eq!(
        document_declared_owner(&document).as_deref(),
        Some("did:bns:alice")
    );
}

#[test]
fn synthesizes_owner_document_from_effective_owner_key() {
    let zone = ZoneResolution {
        input: "example.com".to_string(),
        canonical_name: "alice".to_string(),
        zone_name: "alice".to_string(),
        owner: BnsOwner {
            name: "alice".to_string(),
            effective_owner: Some("T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8".to_string()),
            owner_config: None,
        },
        owner_from_auth_db: false,
        zone_doc: empty_zone_document(),
        boot_doc: empty_boot_document(),
        user_domain: Some("example.com".to_string()),
        self_cert: true,
        relay_sn: None,
        source: ZoneResolutionSource::UserDomain,
    };

    let (document, source) =
        synthesize_owner_document("did:web:example.com", "did:bns:alice", &zone).unwrap();

    assert_eq!(source, "effective-owner");
    assert_eq!(document["id"], "did:web:example.com");
    assert_eq!(document["binded_zone_list"][0], "did:bns:alice");
    assert_eq!(
        document["verificationMethod"][0]["controller"],
        "did:web:example.com"
    );
    assert_eq!(document["buckyos"]["canonicalZone"], "did:bns:alice");
}

#[test]
fn parses_pkx_style_owner_key_strings() {
    let jwk =
        key_like_string_to_jwk("PKX=T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8:bns:alice;")
            .unwrap();
    let value = serde_json::to_value(jwk).unwrap();

    assert_eq!(value["x"], "T4Quc1L6Ogu4N2tTKOvneV1yYnBcmhP89B_RsuFsJZ8");
}

#[test]
fn emits_did_resolution_envelope_when_requested() {
    let response = SnDidResolveResponse {
        did: "did:web:example.com".to_string(),
        doc_type: "owner".to_string(),
        document: EncodedDocument::JsonLd(json!({ "id": "did:web:example.com" })),
        source: SnDidDocumentSource::SynthesizedOwnerDocument,
        profile: SnDidResolverProfile::InternalZoneResolver,
        document_status: Some(SnDidDocumentStatus::Active),
        metadata: json!({
            "buckyos": {
                "resolverRole": "zone_resolver",
                "canonicalZone": "did:bns:alice",
            }
        }),
    };

    assert_eq!(
        response.content_type_for_accept(Some("application/did-resolution")),
        DID_RESOLUTION_CONTENT_TYPE
    );
    let body: Value = serde_json::from_str(
        response
            .body_for_accept(Some("application/did-resolution"))
            .as_str(),
    )
    .unwrap();

    assert_eq!(body["didDocument"]["id"], "did:web:example.com");
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "active"
    );
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["canonicalZone"],
        "did:bns:alice"
    );
}

#[test]
fn resolver_profile_preserves_bns_registry_version() {
    let resolver = resolver_with_users(Vec::new());
    for profile in [
        SnDidResolverProfile::InternalZoneResolver,
        SnDidResolverProfile::PublicSupplement,
    ] {
        let request = SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            profile,
        );
        let mut response = SnDidResolveResponse {
            did: request.did.to_string(),
            doc_type: "owner".to_string(),
            document: EncodedDocument::JsonLd(json!({"id": "did:bns:alice", "iat": 1751500000})),
            source: SnDidDocumentSource::BnsDocument,
            profile,
            document_status: Some(SnDidDocumentStatus::Active),
            metadata: json!({}),
        };
        resolver.apply_profile(
            &request,
            &mut response,
            Some(json!({"registryVersion": 3, "documentVersion": 1751500000})),
        );
        let body: Value = serde_json::from_str(
            &response.body_for_accept(Some("application/did-resolution+json")),
        )
        .unwrap();
        let buckyos = &body["didDocumentMetadata"]["buckyos"];
        assert_eq!(buckyos["registryVersion"], 3);
        if profile == SnDidResolverProfile::InternalZoneResolver {
            assert_eq!(buckyos["documentVersion"], 1751500000u64);
        } else {
            assert!(buckyos.get("documentVersion").is_none());
        }
    }
}

#[test]
fn version_queries_use_version_id_and_version_time_only() {
    assert_eq!(SnDidVersionQuery::from_query(""), Ok(None));
    assert_eq!(
        SnDidVersionQuery::from_query("type=owner&versionId=7"),
        Ok(Some(SnDidVersionQuery::Exact(7)))
    );
    assert_eq!(
        SnDidVersionQuery::from_query("versionTime=8&type=owner"),
        Ok(Some(SnDidVersionQuery::Closest(8)))
    );
    // `iat` is not a query parameter of the resolver API.
    assert_eq!(SnDidVersionQuery::from_query("type=owner&iat=7"), Ok(None));
    for bad in ["versionId=7&versionTime=8", "versionId=7&versionId=8", "versionTime=soon"] {
        assert!(SnDidVersionQuery::from_query(bad).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn version_queries_are_refused_rather_than_answered_with_the_current_document() {
    let resolver = resolver_with_users(vec![auth_user(
        "alice",
        UserState::Active,
        auth_db_owner_key().as_str(),
    )]);
    for profile in [
        SnDidResolverProfile::InternalZoneResolver,
        SnDidResolverProfile::PublicSupplement,
    ] {
        for version in [SnDidVersionQuery::Exact(7), SnDidVersionQuery::Closest(8)] {
            let mut request = SnDidResolveRequest::new(
                DID::from_str("did:bns:alice").unwrap(),
                Some("owner".to_string()),
                None,
                profile,
            );
            request.version = Some(version);
            let error = resolver.resolve(request).await.unwrap_err();
            assert_eq!(error.kind(), SnResolverErrorKind::HistoricalQueryNotSupported);
        }
    }
}

#[tokio::test]
async fn internal_zone_resolver_projects_active_auth_db_owner_with_revision_metadata() {
    let resolver = resolver_with_users(vec![auth_user(
        "alice",
        UserState::Active,
        auth_db_owner_key().as_str(),
    )]);
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();

    assert_eq!(response.document_status, Some(SnDidDocumentStatus::Active));
    assert_eq!(response.source, SnDidDocumentSource::AuthDbProjection);
    assert_eq!(response.status_code(), StatusCode::OK);
    assert_eq!(response.doc_type, "owner");
    let body: Value = serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
    let metadata = &body["didDocumentMetadata"]["buckyos"];
    assert_eq!(body["didDocument"]["id"], "did:bns:alice");
    assert_eq!(metadata["documentStatus"], "active");
    assert_eq!(metadata["effectiveOwner"], "did:bns:alice");
    assert_eq!(metadata["ownerKeySource"], "sn-auth-db");
    assert!(metadata["documentVersion"].as_u64().is_some());
    assert_eq!(metadata["docHash"].as_str().unwrap().len(), 64);
    assert!(
        metadata["validUntil"].as_u64().unwrap() >= metadata["checkedAt"].as_u64().unwrap()
    );
    let first_hash = metadata["docHash"].clone();

    let repeated = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    let repeated_body: Value =
        serde_json::from_str(repeated.body_for_accept(None).as_str()).unwrap();
    assert_eq!(
        repeated_body["didDocumentMetadata"]["buckyos"]["docHash"], first_hash,
        "the same AuthDB revision must not regenerate a different OwnerDocument"
    );
}

#[tokio::test]
async fn internal_zone_resolver_maps_auth_db_negative_owner_states() {
    for (state, expected_status, expected_http) in [
        (
            UserState::Suspended,
            SnDidDocumentStatus::Revoked,
            StatusCode::GONE,
        ),
        (
            UserState::Banned,
            SnDidDocumentStatus::Revoked,
            StatusCode::GONE,
        ),
        (
            UserState::Deleted,
            SnDidDocumentStatus::Tombstoned,
            StatusCode::GONE,
        ),
    ] {
        let resolver = resolver_with_users(vec![auth_user(
            "alice",
            state,
            auth_db_owner_key().as_str(),
        )]);
        let response = resolver
            .resolve(SnDidResolveRequest::new(
                DID::from_str("did:bns:alice").unwrap(),
                Some("owner".to_string()),
                None,
                SnDidResolverProfile::InternalZoneResolver,
            ))
            .await
            .unwrap();
        assert_eq!(response.document_status, Some(expected_status));
        assert_eq!(response.status_code(), expected_http);
        let body: Value =
            serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
        assert!(body["didDocument"].is_null());
        assert_eq!(
            body["didDocumentMetadata"]["buckyos"]["documentStatus"],
            json!(expected_status)
        );
    }
}

#[tokio::test]
async fn internal_zone_resolver_does_not_promote_active_user_without_owner_key() {
    let resolver = resolver_with_users(vec![auth_user("alice", UserState::Active, "")]);
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    assert_eq!(response.document_status, Some(SnDidDocumentStatus::Missing));
    assert_eq!(response.status_code(), StatusCode::NOT_FOUND);
    assert!(response
        .body_for_accept(None)
        .contains("\"documentStatus\":\"missing\""));
}

#[tokio::test]
async fn internal_zone_resolver_maps_only_the_managed_web_owner_suffix() {
    let resolver = resolver_with_users(vec![auth_user(
        "alice",
        UserState::Active,
        auth_db_owner_key().as_str(),
    )]);
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:web:alice.sn.test").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    let body: Value = serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
    assert_eq!(body["didDocument"]["id"], "did:web:alice.sn.test");
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["effectiveOwner"],
        "did:web:alice.sn.test"
    );

    let error = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:web:alice.unmanaged.test").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap_err();
    assert_eq!(error.kind(), SnResolverErrorKind::NotManaged);
}

#[tokio::test]
async fn internal_zone_resolver_returns_complete_device_with_stable_revision_metadata() {
    let document = json!({
        "id": "did:bns:ood1.alice",
        "owner": "did:bns:alice",
        "iat": 42,
        "exp": 253_402_300_799_u64,
        "verificationMethod": [{
            "id": "did:bns:ood1.alice#main_key",
            "type": "JsonWebKey2020",
            "controller": "did:bns:ood1.alice",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": OWNER_X,
            }
        }],
        "authentication": ["did:bns:ood1.alice#main_key"],
    });
    let device_jwt = compact_test_jwt(&document);
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("alice".to_string(), "ood1".to_string()),
        BnsDocument::jwt("alice", "ood1", device_jwt.clone()),
    );
    let resolver = resolver_with_users_and_bns(
        vec![auth_user(
            "alice",
            UserState::Active,
            auth_db_owner_key().as_str(),
        )],
        bns,
    );
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:ood1.alice").unwrap(),
            Some("device".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    let encoded = EncodedDocument::Jwt(device_jwt.clone());
    let body: Value = serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
    let metadata = &body["didDocumentMetadata"]["buckyos"];

    assert_eq!(body["didDocument"], device_jwt);
    assert_eq!(metadata["docType"], "device");
    assert_eq!(metadata["documentStatus"], "active");
    assert_eq!(metadata["effectiveOwner"], "did:bns:alice");
    assert_eq!(metadata["source"], "bns_document");
    assert_eq!(metadata["documentVersion"], 42);
    assert_eq!(
        metadata["docHash"],
        Value::String(document_content_hash(&encoded))
    );
}

#[tokio::test]
async fn internal_zone_resolver_preserves_bns_owner_key_provenance_over_auth_db() {
    let mut bns = StaticBnsReader::default();
    bns.owners.insert(
        "alice".to_string(),
        BnsOwner {
            name: "alice".to_string(),
            effective_owner: Some(OWNER_X.to_string()),
            owner_config: None,
        },
    );
    let resolver = resolver_with_users_and_bns(
        vec![auth_user(
            "alice",
            UserState::Active,
            auth_db_owner_key().as_str(),
        )],
        bns,
    );
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    let body: Value = serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
    let metadata = &body["didDocumentMetadata"]["buckyos"];

    assert_eq!(
        response.source,
        SnDidDocumentSource::SynthesizedOwnerDocument
    );
    assert_eq!(metadata["ownerKeySource"], "effective-owner");
    assert!(metadata.get("authDbRevision").is_none());
}

#[tokio::test]
async fn internal_zone_resolver_keeps_web_device_identity_and_owner_metadata() {
    let document = json!({
        "id": "did:web:ood1.example.com",
        "owner": "did:web:example.com",
        "iat": 42,
        "exp": 253_402_300_799_u64,
        "verificationMethod": [{
            "id": "did:web:ood1.example.com#main_key",
            "type": "JsonWebKey2020",
            "controller": "did:web:ood1.example.com",
            "publicKeyJwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": OWNER_X,
            }
        }],
        "authentication": ["did:web:ood1.example.com#main_key"],
    });
    let device_jwt = compact_test_jwt(&document);
    let mut bns = StaticBnsReader::default();
    bns.documents.insert(
        ("alice".to_string(), "ood1".to_string()),
        BnsDocument::jwt("alice", "ood1", device_jwt.clone()),
    );
    let mut user = auth_user("alice", UserState::Active, auth_db_owner_key().as_str());
    user.user_domain = Some("example.com".to_string());
    let resolver = resolver_with_users_and_bns(vec![user], bns);
    let response = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:web:ood1.example.com").unwrap(),
            Some("device".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap();
    let body: Value = serde_json::from_str(response.body_for_accept(None).as_str()).unwrap();
    let metadata = &body["didDocumentMetadata"]["buckyos"];

    assert_eq!(body["didDocument"], device_jwt);
    assert_eq!(metadata["effectiveOwner"], "did:web:example.com");
    assert_eq!(metadata["canonicalZone"], "did:bns:alice");
    assert_eq!(metadata["source"], "bns_document");
}

#[tokio::test]
async fn internal_zone_resolver_does_not_turn_auth_db_failure_into_missing() {
    let auth = Arc::new(StaticAuthReader {
        users: HashMap::new(),
        fail: true,
    });
    let resolver = Arc::new(SnResolver::new(
        SnResolverConfig::new("sn.test", None, None, None, Vec::new()),
        auth.clone(),
    ));
    let resolver = SnResolverBackedDidResolver::new(resolver, auth, "sn.test");
    let error = resolver
        .resolve(SnDidResolveRequest::new(
            DID::from_str("did:bns:alice").unwrap(),
            Some("owner".to_string()),
            None,
            SnDidResolverProfile::InternalZoneResolver,
        ))
        .await
        .unwrap_err();

    assert_eq!(error.kind(), SnResolverErrorKind::BackendUnavailable);
}

#[test]
fn internal_zone_resolver_canonicalizes_legacy_doc_type_and_defaults_to_envelope() {
    let request = SnDidResolveRequest::new(
        DID::from_str("did:bns:ood1.alice").unwrap(),
        Some("doc".to_string()),
        None,
        SnDidResolverProfile::InternalZoneResolver,
    );
    assert_eq!(request.doc_type(), Some("device"));

    let response = SnDidResolveResponse {
        did: request.did.to_string(),
        doc_type: "device".to_string(),
        document: EncodedDocument::JsonLd(json!({
            "id": "did:bns:ood1.alice",
            "iat": 7,
        })),
        source: SnDidDocumentSource::DeviceMiniDocument,
        profile: SnDidResolverProfile::InternalZoneResolver,
        document_status: Some(SnDidDocumentStatus::Active),
        metadata: json!({"buckyos": {"docType": "device"}}),
    };
    assert_eq!(
        response.content_type_for_accept(None),
        DID_RESOLUTION_CONTENT_TYPE
    );
    assert!(
        serde_json::from_str::<Value>(response.body_for_accept(None).as_str())
            .unwrap()
            .get("didDocument")
            .is_some()
    );

    let jwt_response = SnDidResolveResponse {
        document: EncodedDocument::Jwt("header.payload.signature".to_string()),
        ..response
    };
    let jwt_body: Value =
        serde_json::from_str(jwt_response.body_for_accept(None).as_str()).unwrap();
    assert_eq!(
        jwt_body["didDocument"],
        Value::String("header.payload.signature".to_string())
    );
}
