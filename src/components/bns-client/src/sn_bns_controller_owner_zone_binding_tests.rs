use super::*;
use serde_json::json;

fn owner_document() -> Value {
    json!({
        "id": "did:bns:alice",
        "zone_binding_model_version": 2,
        "binded_zone_list": ["did:web:zone-a.example", "did:web:zone-b.example"],
        "service": [
            {
                "id": "did:bns:alice#profile",
                "type": "Profile",
                "serviceEndpoint": "https://alice.example/profile"
            },
            {
                "id": "did:bns:alice#lastDoc",
                "type": "DIDDoc",
                "serviceEndpoint": "https://zone-a.example/resolve/did:bns:alice"
            }
        ]
    })
}

#[test]
fn canonical_owner_hash_ignores_object_insertion_order() {
    let left = json!({"id":"did:bns:alice","nested":{"b":2,"a":1}});
    let right = json!({"nested":{"a":1,"b":2},"id":"did:bns:alice"});
    assert_eq!(
        canonical_json_sha256(&left).unwrap(),
        canonical_json_sha256(&right).unwrap()
    );
}

#[test]
fn canonical_owner_hash_matches_javascript_number_formatting() {
    let number_fixture = json!({
        "numbers": [333333333.33333329_f64, 1e30_f64, 4.50_f64, 2e-3_f64, 1e-27_f64]
    });
    assert_eq!(
        canonical_json_sha256(&number_fixture).unwrap(),
        "sha256:7c892d3452ad85ad65857a43e8dcac93b79475d2334fc3e85bac5c599142c158"
    );

    let threshold_fixture = json!({"small": 0.000001_f64, "large": 1e20_f64});
    assert_eq!(
        canonical_json_sha256(&threshold_fixture).unwrap(),
        "sha256:ce6cb4ba83bb705700ff9761d727f1f32126cbe558abb6ac4ecd2597234b628a"
    );
}

#[test]
fn canonical_owner_hash_rejects_inexact_integer_values() {
    for unsafe_integer in [
        json!({"value": 9_007_199_254_740_993_u64}),
        json!({"value": i64::MAX}),
        json!({"value": u64::MAX}),
    ] {
        assert!(canonical_json_sha256(&unsafe_integer).is_err());
    }
}

#[test]
fn zone_hostname_uses_configured_web3_bridge() {
    let bridges = HashMap::from([("bns".to_string(), "web3.devtests.org".to_string())]);

    assert_eq!(
        zone_did_hostname_with_bridges("did:bns:alice", &bridges).unwrap(),
        "alice.web3.devtests.org"
    );
    assert_eq!(
        zone_did_hostname_with_bridges("did:web:zone.example", &bridges).unwrap(),
        "zone.example"
    );
    assert_eq!(
        zone_did_hostname_with_bridges("did:dev:device-key", &bridges).unwrap(),
        "device-key.dev.did"
    );
}

#[test]
fn removing_default_zone_promotes_next_zone_and_preserves_other_services() {
    let mut document = owner_document();
    remove_owner_bound_zone(&mut document, "alice", "did:web:zone-a.example", false).unwrap();

    assert_eq!(document["zone_binding_model_version"], json!(2));
    assert_eq!(
        document["binded_zone_list"],
        json!(["did:web:zone-b.example"])
    );
    let services = document["service"].as_array().unwrap();
    assert!(services.iter().any(|service| {
        service["id"] == "did:bns:alice#profile"
            && service["serviceEndpoint"] == "https://alice.example/profile"
    }));
    assert!(services.iter().any(|service| {
        service["id"] == "did:bns:alice#lastDoc"
            && service["serviceEndpoint"] == "https://zone-b.example/resolve/did:bns:alice"
    }));
}

#[test]
fn removing_non_default_zone_keeps_default_last_doc() {
    let mut document = owner_document();
    remove_owner_bound_zone(&mut document, "alice", "did:web:zone-b.example", false).unwrap();

    assert_eq!(
        document["binded_zone_list"],
        json!(["did:web:zone-a.example"])
    );
    let last_doc = document["service"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["id"] == "did:bns:alice#lastDoc")
        .unwrap();
    assert_eq!(
        last_doc["serviceEndpoint"],
        "https://zone-a.example/resolve/did:bns:alice"
    );
}

#[test]
fn removing_last_zone_records_v2_unbound_state() {
    let mut document = json!({
        "id": "did:bns:alice",
        "binded_zone_list": ["did:web:zone-a.example"],
        "service": [
            {"id":"did:bns:alice#lastDoc","type":"DIDDoc","serviceEndpoint":"old"},
            {"id":"did:bns:alice#profile","type":"Profile","serviceEndpoint":"keep"}
        ]
    });
    remove_owner_bound_zone(&mut document, "alice", "did:web:zone-a.example", false).unwrap();

    assert_eq!(document["zone_binding_model_version"], json!(2));
    assert!(document.get("binded_zone_list").is_none());
    assert_eq!(
        document["service"],
        json!([{"id":"did:bns:alice#profile","type":"Profile","serviceEndpoint":"keep"}])
    );
}

#[test]
fn removal_is_exact_and_rejects_unsupported_or_unbound_state() {
    let mut document = owner_document();
    let error = remove_owner_bound_zone(&mut document, "alice", "did:web:zone.example", false)
        .unwrap_err();
    assert!(matches!(error, SnBnsControllerError::ZoneNotBound { .. }));

    document["zone_binding_model_version"] = json!(3);
    let error =
        remove_owner_bound_zone(&mut document, "alice", "did:web:zone-a.example", false)
            .unwrap_err();
    assert!(matches!(error, SnBnsControllerError::InvalidInput(_)));
    assert!(error
        .to_string()
        .contains("unsupported zone_binding_model_version"));

    document["zone_binding_model_version"] = json!("2");
    let error =
        remove_owner_bound_zone(&mut document, "alice", "did:web:zone-a.example", false)
            .unwrap_err();
    assert!(matches!(error, SnBnsControllerError::InvalidInput(_)));
    assert!(error.to_string().contains("must be an unsigned integer"));
}

#[test]
fn legacy_same_name_unlink_requires_explicit_confirmed_candidate() {
    let mut legacy = json!({
        "id": "did:bns:alice",
        "service": [
            {"id":"did:bns:alice#lastDoc","type":"DIDDoc","serviceEndpoint":"legacy"},
            {"id":"did:bns:alice#profile","type":"Profile","serviceEndpoint":"keep"}
        ]
    });
    assert!(legacy_implicit_same_name_candidate(
        &legacy,
        "alice",
        "did:bns:alice"
    ));

    let mut rejected = legacy.clone();
    assert!(matches!(
        remove_owner_bound_zone(&mut rejected, "alice", "did:bns:alice", false),
        Err(SnBnsControllerError::ZoneNotBound { .. })
    ));

    remove_owner_bound_zone(&mut legacy, "alice", "did:bns:alice", true).unwrap();
    assert_eq!(legacy["zone_binding_model_version"], json!(2));
    assert!(legacy.get("binded_zone_list").is_none());
    assert_eq!(
        legacy["service"],
        json!([{"id":"did:bns:alice#profile","type":"Profile","serviceEndpoint":"keep"}])
    );

    let explicit_unbound = json!({
        "id": "did:bns:alice",
        "zone_binding_model_version": 2
    });
    assert!(!legacy_implicit_same_name_candidate(
        &explicit_unbound,
        "alice",
        "did:bns:alice"
    ));
}

#[test]
fn owner_hash_requires_lowercase_sha256_format() {
    assert!(validate_owner_document_hash(
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    .is_ok());
    assert!(validate_owner_document_hash(
        "sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
    )
    .is_err());
    assert!(validate_owner_document_hash("0123").is_err());
}
