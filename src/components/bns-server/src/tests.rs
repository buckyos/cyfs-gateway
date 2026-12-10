use super::*;
use bns_client::{
    BnsIndexerApi, BnsNameReq, BnsRpcEnvelope, BnsSubmitRawTxReq, METHOD_QUERY_NAME_STATE,
};
use bns_indexer::{
    CallAuthority, DocumentRef, DocumentStatus, MutationGuard, NameStatus, RegisterOptions,
};
use http::{Request, StatusCode};
use kRPC::{RPCErrors, RPCRequest, RPCResult};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const OWNER: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TX_HASH: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

#[tokio::test]
async fn normalizes_configured_rpc_path() {
    let server = SqliteBnsIndexerHttpServer::open_memory()
        .unwrap()
        .config()
        .clone()
        .with_rpc_path("kapi/custom/");
    assert_eq!(server.rpc_path, "/kapi/custom");
}

#[tokio::test]
async fn rejects_non_bns_indexer_paths() {
    let server = SqliteBnsIndexerHttpServer::open_memory().unwrap();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/wrong")
        .body(full_body(Bytes::new()))
        .unwrap();

    let response = server
        .serve_request(request, StreamInfo::new("127.0.0.1:1".to_string()))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bns_indexer_rpc_rejects_legacy_writes() {
    let server = SqliteBnsIndexerHttpServer::open_memory().unwrap();
    let error = server
        .handle_rpc_call(
            RPCRequest::new("name.register", serde_json::json!({})),
            "127.0.0.1".parse().unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, RPCErrors::UnknownMethod(method) if method == "name.register"));
}

#[tokio::test]
async fn wraps_registry_errors_in_successful_rpc_envelope() {
    let server = SqliteBnsIndexerHttpServer::open_memory().unwrap();
    let rpc_req = RPCRequest::new(
        METHOD_QUERY_NAME_STATE,
        serde_json::to_value(BnsNameReq::new("not..valid")).unwrap(),
    );

    let response = server
        .handle_rpc_call(rpc_req, "127.0.0.1".parse().unwrap())
        .await
        .unwrap();
    let value = match response.result {
        RPCResult::Success(value) => value,
        RPCResult::Failed(error) => panic!("unexpected rpc failure: {error}"),
    };
    let envelope: BnsRpcEnvelope<Option<serde_json::Value>> =
        serde_json::from_value(value).unwrap();

    assert!(!envelope.ok);
    assert_eq!(
        envelope.error.unwrap().code,
        bns_indexer::BnsRegistryError::InvalidName {
            name: "not..valid".to_string(),
            reason: String::new(),
        }
        .code()
    );
}

#[tokio::test]
async fn health_endpoint_returns_ok() {
    let server = SqliteBnsIndexerHttpServer::open_memory().unwrap();
    let request = Request::builder()
        .method(Method::GET)
        .uri("/health")
        .body(full_body(Bytes::new()))
        .unwrap();

    let response = server
        .serve_request(request, StreamInfo::new("127.0.0.1:1".to_string()))
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn contract_server_defaults_to_bns_rpc_path() {
    let server =
        SqliteBnsServerHttpServer::open_memory_contract("http://127.0.0.1:8545").unwrap();
    assert_eq!(server.rpc_path(), BNS_SERVER_RPC_PATH);
}

#[tokio::test]
async fn contract_server_reads_projection() {
    let store = SqliteBnsRegistryStore::open_memory().unwrap();
    store
        .transact(|tx| {
            tx.put_name(&NameState {
                name: "alice".to_string(),
                asset_owner: OWNER.to_string(),
                semantic_owner: Principal::unset(),
                effective_owner: Principal::chain_account(OWNER),
                owner_source: OwnerSource::AssetOwnerFallback,
                standard_transfer_enabled: true,
                status: NameStatus::Active,
                registered_at: 1,
                expire_at: 4_102_444_800,
                grace_until: 4_102_531_200,
                updated_at: 2,
                name_seq: 1,
                owner_document_version: 0,
                min_document_iat: 0,
                owner_policy_seq: 0,
                lineage_epoch: 0,
                renewable: true,
                transferable: true,
                allow_delegated_subnames: false,
                namespace_policy_hash: ZERO_HASH.to_string(),
                payment_policy_hash: ZERO_HASH.to_string(),
                alias_state_hash: ZERO_HASH.to_string(),
            })?;
            tx.put_document(&DocumentState {
                name: "alice".to_string(),
                doc_type: "owner".to_string(),
                version: 1,
                previous_version: 0,
                status: DocumentStatus::Active,
                document: DocumentRef::inline(br#"{"id":"did:bns:alice"}"#),
                controller: Principal::unset(),
                beneficiary: Principal::unset(),
                payment_target: String::new(),
                valid_from: 0,
                expire_at: 0,
                revoked_at: 0,
                controller_policy_hash: ZERO_HASH.to_string(),
                payment_policy_hash: ZERO_HASH.to_string(),
                split_policy_hash: ZERO_HASH.to_string(),
                price_policy_hash: ZERO_HASH.to_string(),
                rights_policy_hash: ZERO_HASH.to_string(),
                document_state_hash: ZERO_HASH.to_string(),
            })?;
            Ok(())
        })
        .unwrap();

    let handler = BnsContractServerHandler::new(store, "http://127.0.0.1:8545");
    let state = handler.query_name_state("alice").await.unwrap().unwrap();
    assert_eq!(state.name, "alice");
    assert_eq!(state.effective_owner, Principal::chain_account(OWNER));

    let resolved = handler.resolve_document("alice", "owner").await.unwrap();
    assert_eq!(
        resolved.owner.effective_owner,
        Principal::chain_account(OWNER)
    );
    assert_eq!(resolved.document_state.version, 1);
    assert_eq!(resolved.proof_root, ZERO_HASH);
}

#[tokio::test]
async fn contract_server_forwards_signed_raw_tx() {
    let endpoint = spawn_eth_rpc_stub("0x02abcd").await;
    let handler =
        BnsContractServerHandler::new(SqliteBnsRegistryStore::open_memory().unwrap(), endpoint);

    let response = handler
        .submit_raw_tx(BnsSubmitRawTxReq::from_hex("0x02abcd"))
        .await
        .unwrap();

    assert_eq!(response.tx_hash, TX_HASH);
}

#[tokio::test]
async fn contract_server_rpc_does_not_dispatch_legacy_write_methods() {
    let server =
        SqliteBnsServerHttpServer::open_memory_contract("http://127.0.0.1:8545").unwrap();
    let rpc_req = RPCRequest::new("name.register", serde_json::json!({}));

    let error = server
        .handle_rpc_call(rpc_req, "127.0.0.1".parse().unwrap())
        .await
        .unwrap_err();

    assert!(matches!(error, RPCErrors::UnknownMethod(method) if method == "name.register"));
}

#[test]
fn constructs_server_from_existing_registry() {
    let registry = Arc::new(CentralizedBnsRegistry::new_legacy_state_machine(
        SqliteBnsRegistryStore::open_memory().unwrap(),
    ));
    registry
        .register_name(
            "bob",
            OWNER,
            RegisterOptions::default(),
            vec![],
            CallAuthority::public(),
            MutationGuard::default(),
        )
        .unwrap();

    let server = SqliteBnsIndexerHttpServer::from_registry(registry.clone());
    assert_eq!(server.id(), "bns-indexer");
    assert_eq!(
        registry.resolve_owner("bob").unwrap().effective_owner,
        Principal::chain_account(OWNER)
    );
}

async fn spawn_eth_rpc_stub(expected_raw_tx: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = read_http_request(&mut stream).await;
        assert!(request.contains("eth_sendRawTransaction"));
        assert!(request.contains(expected_raw_tx));

        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":"{TX_HASH}"}}"#);
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(response.as_bytes()).await.unwrap();
    });
    format!("http://{}", addr)
}

async fn read_http_request(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "client closed before sending a complete request");
        buf.extend_from_slice(&chunk[..n]);
        if http_request_is_complete(&buf) {
            return String::from_utf8(buf).unwrap();
        }
    }
}

fn http_request_is_complete(buf: &[u8]) -> bool {
    let Some(header_end) = buf.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| {
            line.split_once(':').and_then(|(name, value)| {
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
        })
        .unwrap_or(0);
    buf.len() >= header_end + 4 + content_length
}

// ---- DID resolver HTTP binding (doc/http_did_resolver_api.md) ----

const FAR_FUTURE: u64 = 4102444800; // 2100-01-01

fn resolver_name_state(name: &str, status: NameStatus) -> NameState {
    NameState {
        name: name.to_string(),
        asset_owner: OWNER.to_string(),
        semantic_owner: Principal::unset(),
        effective_owner: Principal::chain_account(OWNER),
        owner_source: OwnerSource::AssetOwnerFallback,
        standard_transfer_enabled: true,
        status,
        registered_at: 1,
        expire_at: FAR_FUTURE,
        grace_until: FAR_FUTURE + 100,
        updated_at: 2,
        name_seq: 1,
        owner_document_version: 0,
        min_document_iat: 0,
        owner_policy_seq: 0,
        lineage_epoch: 1,
        renewable: true,
        transferable: true,
        allow_delegated_subnames: false,
        namespace_policy_hash: ZERO_HASH.to_string(),
        payment_policy_hash: ZERO_HASH.to_string(),
        alias_state_hash: ZERO_HASH.to_string(),
    }
}

fn resolver_document_state(
    name: &str,
    doc_type: &str,
    version: u64,
    status: DocumentStatus,
    content: &[u8],
) -> DocumentState {
    DocumentState {
        name: name.to_string(),
        doc_type: doc_type.to_string(),
        version,
        previous_version: 0,
        status,
        document: DocumentRef::inline(content),
        controller: Principal::unset(),
        beneficiary: Principal::unset(),
        payment_target: String::new(),
        valid_from: 0,
        expire_at: 0,
        revoked_at: 0,
        controller_policy_hash: ZERO_HASH.to_string(),
        payment_policy_hash: ZERO_HASH.to_string(),
        split_policy_hash: ZERO_HASH.to_string(),
        price_policy_hash: ZERO_HASH.to_string(),
        rights_policy_hash: ZERO_HASH.to_string(),
        document_state_hash: ZERO_HASH.to_string(),
    }
}

fn resolver_identity_json(name: &str, doc_type: &str, iat: u64) -> Value {
    let (_, public) = name_lib::generate_ed25519_key_pair();
    let public = serde_json::from_value(public).unwrap();
    let did = DID::new("bns", name);
    let mut value = if doc_type == "owner" {
        serde_json::to_value(OwnerDocument::new(did, name.into(), name.into(), public)).unwrap()
    } else {
        serde_json::to_value(ZoneDocument::new(did.clone(), did, public)).unwrap()
    };
    value["iat"] = json!(iat);
    value["exp"] = json!(FAR_FUTURE);
    if doc_type == "zone" { value["oods"] = json!(["ood1"]); }
    value
}

fn resolver_seeded_store() -> SqliteBnsRegistryStore {
    let store = SqliteBnsRegistryStore::open_memory().unwrap();
    store
        .transact(|tx| {
            // alice: active name with several document states.
            tx.put_name(&resolver_name_state("alice", NameStatus::Active))?;
            tx.put_authority_set(&AuthoritySetState {
                name: "alice".to_string(),
                authority_seq: 1,
                authority_root: ZERO_HASH.to_string(),
                active_key_count: 1,
            })?;
            let mut owner_doc = resolver_document_state(
                "alice",
                "owner",
                3,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("alice", "owner", 1751500000)).unwrap(),
            );
            owner_doc.previous_version = 2;
            tx.put_document(&owner_doc)?;
            tx.put_document(&resolver_document_state(
                "alice",
                "zone",
                7,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("alice", "zone", 1751500100)).unwrap(),
            ))?;
            tx.put_document(&resolver_document_state(
                "alice",
                "profile",
                1,
                DocumentStatus::Revoked,
                br#"{"id":"did:bns:alice"}"#,
            ))?;
            let mut lapsed_doc = resolver_document_state(
                "alice",
                "old",
                2,
                DocumentStatus::Active,
                br#"{"id":"did:bns:alice"}"#,
            );
            lapsed_doc.expire_at = 1;
            tx.put_document(&lapsed_doc)?;
            tx.put_document(&resolver_document_state(
                "alice",
                "jwt-doc",
                1,
                DocumentStatus::Active,
                b"eyJhbGciOiJFZERTQSJ9.eyJpZCI6ImRpZDpibnM6YWxpY2UifQ.c2ln",
            ))?;

            // team: semantic owner points at the alice BNS name.
            let mut team = resolver_name_state("team", NameStatus::Active);
            team.semantic_owner = Principal::bns_name("alice")?;
            tx.put_name(&team)?;
            tx.put_document(&resolver_document_state(
                "team",
                "zone",
                1,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("team", "zone", 1751500000)).unwrap(),
            ))?;

            // gone: tombstoned name whose documents must report tombstoned.
            tx.put_name(&resolver_name_state("gone", NameStatus::Tombstoned))?;
            tx.put_document(&resolver_document_state(
                "gone",
                "zone",
                1,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("gone", "zone", 1751500000)).unwrap(),
            ))?;

            // moved: active documents behind a MigratedTo alias.
            tx.put_name(&resolver_name_state("moved", NameStatus::Active))?;
            tx.put_document(&resolver_document_state(
                "moved",
                "zone",
                1,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("moved", "zone", 1751500000)).unwrap(),
            ))?;
            tx.put_alias(&bns_indexer::AliasState {
                name: "moved".to_string(),
                kind: AliasKind::MigratedTo,
                target_did: "did:bns:alice".to_string(),
                proof_hash: ZERO_HASH.to_string(),
                set_at: 1,
                name_seq: 1,
            })?;

            // lapsed: raw projection remains Active, but the name-level
            // validity window has elapsed and must be derived on reads.
            let mut lapsed = resolver_name_state("lapsed", NameStatus::Active);
            lapsed.expire_at = 1;
            lapsed.grace_until = 2;
            tx.put_name(&lapsed)?;
            tx.put_document(&resolver_document_state(
                "lapsed",
                "zone",
                1,
                DocumentStatus::Active,
                &serde_json::to_vec(&resolver_identity_json("lapsed", "zone", 1751500000)).unwrap(),
            ))?;
            Ok(())
        })
        .unwrap();
    store
}

fn resolver_contract_server() -> SqliteBnsServerHttpServer {
    BnsContractHttpServer::from_contract_store(resolver_seeded_store(), "http://127.0.0.1:1")
}

fn resolver_indexer_server() -> SqliteBnsIndexerHttpServer {
    let registry = Arc::new(CentralizedBnsRegistry::new(resolver_seeded_store()));
    SqliteBnsIndexerHttpServer::from_registry(registry)
}

async fn resolver_request<S: HttpServer + ?Sized>(
    server: &S,
    method: Method,
    uri: &str,
) -> (StatusCode, Value, http::HeaderMap) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(full_body(Bytes::new()))
        .unwrap();
    let response = server
        .serve_request(request, StreamInfo::new("127.0.0.1:1".to_string()))
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (parts.status, value, parts.headers)
}

#[tokio::test]
async fn did_resolver_returns_active_owner_document() {
    let server = resolver_contract_server();
    let (status, body, headers) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=owner",
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(http::header::CONTENT_TYPE).unwrap(),
        "application/did-resolution+json"
    );
    // Protocol §2: stale answers must not survive in caches past a
    // revocation, so every resolver response opts out of caching.
    assert_eq!(
        headers.get(http::header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(headers.contains_key(http::header::ACCESS_CONTROL_ALLOW_ORIGIN));

    assert_eq!(
        body["didResolutionMetadata"]["contentType"],
        "application/did+ld+json"
    );
    assert_eq!(body["didDocument"]["id"], "did:bns:alice");
    let metadata = &body["didDocumentMetadata"];
    let iat = body["didDocument"]["iat"].as_u64().unwrap();
    assert_eq!(metadata["versionId"], iat.to_string());
    assert_eq!(metadata["deactivated"], false);
    let buckyos = &metadata["buckyos"];
    assert_eq!(buckyos["docType"], "owner");
    assert_eq!(buckyos["documentStatus"], "active");
    assert_eq!(buckyos["documentVersion"], iat);
    assert_eq!(buckyos["registryVersion"], 3);
    assert_eq!(buckyos["latestIat"], iat);
    assert_eq!(buckyos["docHash"], document_content_hash(&EncodedDocument::JsonLd(body["didDocument"].clone())));
    assert_eq!(buckyos["authoritySeq"], 1);
    // Chain-account owners have no DID form yet: the field must be
    // omitted, never serialized as the internal principal JSON.
    assert!(buckyos.get("effectiveOwner").is_none());
    // Old-draft fields were dropped from the trimmed protocol and must
    // stay off the wire.
    for legacy in [
        "previousVersion",
        "lineageEpoch",
        "ownerSource",
        "authorityRoot",
    ] {
        assert!(buckyos.get(legacy).is_none(), "legacy field {legacy}");
    }
    for legacy in ["nextVersionId", "canonicalId", "equivalentId"] {
        assert!(metadata.get(legacy).is_none(), "legacy field {legacy}");
    }
}

#[tokio::test]
#[ignore = "cross-repository Node Active/Relay integration server"]
async fn serve_node_active_authority_fixture() {
    let path = std::env::var("BUCKYOS_ACTIVE_FIXTURE").expect("fixture path");
    let fixture: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let store = resolver_seeded_store();
    store
        .transact(|tx| {
            let documents = if let Some(documents) = fixture["documents"].as_array() {
                documents
                    .iter()
                    .map(|document| {
                        (
                            document["name"].as_str().unwrap().to_string(),
                            document["doc_type"].as_str().unwrap().to_string(),
                            document["content"].as_str().unwrap().as_bytes().to_vec(),
                        )
                    })
                    .collect::<Vec<_>>()
            } else {
                [
                    ("owner", serde_json::to_vec(&fixture["owner"]).unwrap()),
                    (
                        "zone",
                        fixture["zone_jwt"].as_str().unwrap().as_bytes().to_vec(),
                    ),
                    (
                        "ood1",
                        fixture["device_jwt"].as_str().unwrap().as_bytes().to_vec(),
                    ),
                ]
                .into_iter()
                .map(|(slot, bytes)| ("alice".to_string(), slot.to_string(), bytes))
                .collect()
            };
            for (name, slot, bytes) in documents {
                tx.put_document(&resolver_document_state(
                    &name,
                    &slot,
                    10,
                    DocumentStatus::Active,
                    &bytes,
                ))?;
            }
            Ok(())
        })
        .unwrap();
    let registry = Arc::new(CentralizedBnsRegistry::new(store));
    let server = Arc::new(SqliteBnsIndexerHttpServer::from_registry(registry));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = spawn_listener(listener, server).unwrap();
    std::fs::write(
        format!("{path}.url"),
        format!("http://{}", handle.local_addr()),
    )
    .unwrap();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    while !std::path::Path::new(&format!("{path}.stop")).exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "integration client did not finish"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    handle.shutdown().await;
}


fn resolver_test_client(addr: impl std::fmt::Display) -> name_client::NameClient {
    let client = name_client::NameClient::new(name_client::NameClientConfig::for_test());
    client.set_method_authority(
        "bns",
        Arc::new(name_client::BaseHttpProvider::new(&format!("http://{addr}"))),
    );
    client
}

/// 旧 `ResolveSourcePolicy::RemoteAuthority`：只查 authority，跳过本机和 Zone locker，强制本轮查询。
fn remote_authority_opts() -> name_client::ResolveOpts {
    name_client::ResolveOpts::new()
        .authority_only()
        .without_local_lock()
        .without_zone_lock()
        .with_force_authority_query()
        .normalize(std::time::Duration::from_secs(20))
}

/// 旧 `ResolveSourcePolicy::LocalOnly`。
fn local_only_opts() -> name_client::ResolveOpts {
    name_client::ResolveOpts::new().strictly_offline()
}

async fn resolve_current(
    client: &name_client::NameClient,
    did: &name_lib::DID,
    doc_type: Option<name_lib::DidDocType>,
    opts: name_client::ResolveOpts,
) -> name_lib::NSResult<name_lib::EncodedDocument> {
    let current = name_client::Revision::current();
    let result = client.resolve_did_ex(did, doc_type, current.clone(), opts).await?;
    name_client::select_or_error(&result, &current)
}

/// AuthorityCurrent：只接受本轮 authority receipt 精确绑定的有效设备文档（与 node-active 的设备门禁一致）。
async fn resolve_authority_current_device(
    client: &name_client::NameClient,
    did: &name_lib::DID,
) -> Option<name_lib::EncodedDocument> {
    let opts = remote_authority_opts();
    let result = client
        .resolve_did_ex(
            did,
            Some(name_lib::DidDocType::Device),
            name_client::Revision::current(),
            opts.clone(),
        )
        .await
        .ok()?;
    name_client::select_authority_current(&result, opts.receipts()).map(|choice| choice.doc)
}

#[tokio::test]
async fn did_resolver_parent_migration_does_not_redirect_device_identity() {
    let store = resolver_seeded_store();
    store.transact(|tx| tx.put_document(&resolver_document_state(
        "moved", "ood1", 1, DocumentStatus::Active, br#"{"id":"did:bns:ood1.moved","iat":1750000000}"#,
    ))).unwrap();
    let registry = Arc::new(CentralizedBnsRegistry::new(store));
    let server = Arc::new(SqliteBnsIndexerHttpServer::from_registry(registry.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = spawn_listener(listener, server.clone()).unwrap();
    let client = resolver_test_client(handle.local_addr());
    let did = DID::new("bns", "ood1.moved");
    let (status, body, _) = resolver_request(server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.moved?type=device").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body["didDocument"].is_null());
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], "missing");
    assert!(body["didDocumentMetadata"]["buckyos"].get("migrationTarget").is_none());
    assert!(resolve_current(&client, &did, None, remote_authority_opts()).await.is_err());
    registry.store().transact(|tx| {
        tx.put_name(&resolver_name_state("ood1.moved", NameStatus::Active))?;
        // 新协议要求文档能得出 iat，否则 resolver 回答无法给出 (iat, hash)。
        tx.put_document(&resolver_document_state("ood1.moved", "zone", 1, DocumentStatus::Active, &serde_json::to_vec(&resolver_identity_json("ood1.moved", "zone", 1750000000)).unwrap()))
    }).unwrap();
    let document = resolve_current(&client, &did, None, remote_authority_opts()).await.unwrap();
    assert_eq!(document.to_json_value().unwrap()["id"], did.to_string());
    let (_, body, _) = resolver_request(server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:moved").await;
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["migrationTarget"], "did:bns:alice");
    handle.shutdown().await;
}

#[tokio::test]
async fn did_resolver_owner_policy_revokes_device_and_expiry_keeps_verified_best() {
    use name_lib::*;
    for cause in ["owner_cutoff", "iat_floor", "owner_expiry", "device_expiry", "zone_expiry"] {
        let (pem, public) = generate_ed25519_key_pair();
        let keyfile = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(keyfile.path(), pem).unwrap();
        let key = load_private_key(keyfile.path()).unwrap();
        let did = DID::new("bns", "ood1.alice");
        let parent = DID::new("bns", "alice");
        let mut owner = OwnerDocument::new(parent.clone(), "alice".into(), "Alice".into(), serde_json::from_value(public).unwrap());
        let mut value = serde_json::to_value(DeviceDocument::new_by_jwk("ood1", owner.get_default_key().unwrap())).unwrap();
        value["id"] = json!(did.to_string());
        value["owner"] = json!(parent.to_string());
        value["zone_did"] = json!(parent.to_string());
        value["verificationMethod"][0]["controller"] = json!(did.to_string());
        let mut device: DeviceDocument = serde_json::from_value(value).unwrap();
        let mut zone = ZoneDocument::new(parent.clone(), parent, owner.get_default_key().unwrap());
        let now = now_timestamp();
        device.iat = now - 400;
        zone.iat = now - 399;
        zone.devices.insert("ood1".into(), device.clone());
        let store = resolver_seeded_store();
        let original = device.encode(Some(&key)).unwrap();
        store.transact(|tx| {
            for (slot, bytes) in [
                ("owner", serde_json::to_vec(&owner).unwrap()),
                ("zone", zone.encode(Some(&key)).unwrap().to_string().into_bytes()),
                ("ood1", original.to_string().into_bytes()),
            ] { tx.put_document(&resolver_document_state("alice", slot, 10, DocumentStatus::Active, &bytes))?; }
            Ok(())
        }).unwrap();
        let registry = Arc::new(CentralizedBnsRegistry::new(store));
        let server = Arc::new(SqliteBnsIndexerHttpServer::from_registry(registry.clone()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let handle = spawn_listener(listener, server.clone()).unwrap();
        let client = resolver_test_client(handle.local_addr());
        // 要设备文档就显式传 device（resolve-did D4）。
        let device_type = Some(DidDocType::Device);
        assert_eq!(resolve_current(&client, &did, device_type.clone(), remote_authority_opts()).await.unwrap(), original, "{cause}");
        let (status, source) = match cause {
            "owner_cutoff" => { owner.valid_iat = Some(now - 300); (DocumentStatus::Revoked, "owner") }
            "iat_floor" => (DocumentStatus::Revoked, "ood1"),
            "owner_expiry" => { owner.exp = now - 120; (DocumentStatus::Expired, "owner") }
            "device_expiry" => { device.exp = now - 120; (DocumentStatus::Expired, "ood1") }
            "zone_expiry" => { zone.exp = now - 120; (DocumentStatus::Expired, "zone") }
            _ => unreachable!(),
        };
        registry.store().transact(|tx| {
            if cause == "iat_floor" {
                let mut state = tx.get_name("alice")?.unwrap();
                state.min_document_iat = now - 300;
                state.owner_policy_seq += 1;
                tx.put_name(&state)?;
            }
            for (slot, bytes) in [
                ("owner", serde_json::to_vec(&owner).unwrap()),
                ("zone", zone.encode(Some(&key)).unwrap().to_string().into_bytes()),
                ("ood1", device.encode(Some(&key)).unwrap().to_string().into_bytes()),
            ] { tx.put_document(&resolver_document_state("alice", slot, 11, DocumentStatus::Active, &bytes))?; }
            Ok(())
        }).unwrap();
        let (http, body, _) = resolver_request(server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.alice?type=device").await;
        assert_eq!(http, if status == DocumentStatus::Revoked { StatusCode::GONE } else { StatusCode::OK }, "{cause}");
        assert!(body["didDocument"].is_null(), "{cause}");
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], status.as_str(), "{cause}");
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["sourceDocType"], source, "{cause}");
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["sourceDocumentStatus"], "active", "{cause}");
        if status == DocumentStatus::Revoked {
            // 撤销撤掉本机已有选择资格,远端和本机都不再返回旧文档。
            assert!(resolve_current(&client, &did, device_type.clone(), remote_authority_opts()).await.is_err(), "{cause}");
            assert!(resolve_current(&client, &did, device_type.clone(), local_only_opts()).await.is_err(), "{cause}");
        } else {
            // authority 的类型级 expired 不撤掉选择资格:本机已验证、自身 exp 未到的
            // best 仍可选(2026-10-20 裁决,保留 resolve-did 重构后的语义)。
            assert_eq!(resolve_current(&client, &did, device_type.clone(), remote_authority_opts()).await.unwrap(), original, "{cause}");
            assert_eq!(resolve_current(&client, &did, device_type.clone(), local_only_opts()).await.unwrap(), original, "{cause}");
        }
        owner.exp = FAR_FUTURE;
        device.exp = FAR_FUTURE;
        zone.exp = FAR_FUTURE;
        device.iat = now;
        zone.iat = now + 1;
        let (_, rotated_key) = generate_ed25519_key_pair();
        let mut value = serde_json::to_value(&device).unwrap();
        value["verificationMethod"][0]["publicKeyJwk"] = rotated_key;
        device = serde_json::from_value(value).unwrap();
        zone.devices.insert("ood1".into(), device.clone());
        let recovered = device.encode(Some(&key)).unwrap();
        registry.store().transact(|tx| {
            for (slot, bytes) in [
                ("owner", serde_json::to_vec(&owner).unwrap()),
                ("zone", zone.encode(Some(&key)).unwrap().to_string().into_bytes()),
                ("ood1", recovered.to_string().into_bytes()),
            ] { tx.put_document(&resolver_document_state("alice", slot, 12, DocumentStatus::Active, &bytes))?; }
            Ok(())
        }).unwrap();
        assert_eq!(resolve_current(&client, &did, device_type.clone(), remote_authority_opts()).await.unwrap(), recovered, "{cause}");
        assert_eq!(resolve_current(&client, &did, device_type.clone(), local_only_opts()).await.unwrap(), recovered, "{cause}");
        handle.shutdown().await;
    }
}

#[tokio::test]
async fn did_resolver_node_active_device_slots() {
    use name_lib::*;
    let (pem, public) = generate_ed25519_key_pair();
    let keyfile = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(keyfile.path(), pem).unwrap();
    let key = load_private_key(keyfile.path()).unwrap();
    let jwk = serde_json::from_value(public).unwrap();
    let owner_did = DID::new("bns", "alice");
    let owner = OwnerDocument::new(owner_did.clone(), "alice".into(), "Alice".into(), jwk);
    let mut zone = ZoneDocument::new(
        owner_did.clone(),
        owner_did.clone(),
        owner.get_default_key().unwrap(),
    );
    let store = resolver_seeded_store();
    let mut devices = Vec::new();
    for short in ["ood1", "ood2"] {
        let (_, public) = generate_ed25519_key_pair();
        let mut value = serde_json::to_value(DeviceDocument::new_by_jwk(
            short,
            serde_json::from_value(public).unwrap(),
        ))
        .unwrap();
        let did = format!("did:bns:{short}.alice");
        value["id"] = json!(did);
        value["owner"] = json!("did:bns:alice");
        value["zone_did"] = json!("did:bns:alice");
        for method in value["verificationMethod"].as_array_mut().unwrap() {
            method["controller"] = json!(did);
        }
        let device: DeviceDocument = serde_json::from_value(value).unwrap();
        zone.devices.insert(short.into(), device.clone());
        let EncodedDocument::Jwt(jwt) = device.encode(Some(&key)).unwrap() else {
            panic!()
        };
        devices.push((device, jwt));
    }
    let EncodedDocument::Jwt(zone_jwt) = zone.encode(Some(&key)).unwrap() else {
        panic!()
    };
    store
        .transact(|tx| {
            tx.put_document(&resolver_document_state(
                "alice",
                "owner",
                4,
                DocumentStatus::Active,
                &serde_json::to_vec(&owner).unwrap(),
            ))?;
            tx.put_document(&resolver_document_state(
                "alice",
                "zone",
                8,
                DocumentStatus::Active,
                zone_jwt.as_bytes(),
            ))?;
            for (device, jwt) in &devices {
                tx.put_document(&resolver_document_state(
                    "alice",
                    &device.name,
                    1,
                    DocumentStatus::Active,
                    jwt.as_bytes(),
                ))?;
            }
            Ok(())
        })
        .unwrap();
    let registry = Arc::new(CentralizedBnsRegistry::new(store));
    let server = Arc::new(SqliteBnsIndexerHttpServer::from_registry(registry.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = spawn_listener(listener, server.clone()).unwrap();
    let client = resolver_test_client(handle.local_addr());
    for (device, jwt) in &devices {
        // 旧 `BodyEvidence::Anchored`：本轮 authority 回答精确绑定了这份文档。
        let document = resolve_authority_current_device(&client, &device.id)
            .await
            .expect("authority-current device document");
        assert_eq!(document, EncodedDocument::Jwt(jwt.clone()));
        assert!(DeviceDocument::decode(&document, None)
            .unwrap()
            .get_auth_key(None)
            .is_some());
        let (_, envelope, _) = resolver_request(
            server.as_ref(),
            Method::GET,
            &format!("/1.0/identifiers/{}?type=device", device.id.to_string()),
        )
        .await;
        assert_eq!(
            envelope["didDocumentMetadata"]["buckyos"]["sourceName"],
            "alice"
        );
        assert_eq!(
            envelope["didDocumentMetadata"]["buckyos"]["sourceDocType"],
            device.name
        );
        assert_eq!(
            envelope["didDocumentMetadata"]["versionId"],
            device.iat.to_string()
        );
        assert_eq!(
            envelope["didDocumentMetadata"]["buckyos"]["documentVersion"],
            device.iat
        );
        assert_eq!(envelope["didDocumentMetadata"]["buckyos"]["registryVersion"], 1);
        // 显式 `type=device` 同样投影到父名的设备槽位（resolve-did D4）。
        let (status, typed, _) = resolver_request(
            server.as_ref(),
            Method::GET,
            &format!("/1.0/identifiers/{}?type=device", device.id.to_string()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(typed["didDocumentMetadata"]["buckyos"]["docType"], "device");
        assert_eq!(typed["didDocument"], *jwt);
        for suffix in ["", "?type=zone"] {
            let (status, zone_query, _) = resolver_request(
                server.as_ref(), Method::GET,
                &format!("/1.0/identifiers/{}{suffix}", device.id.to_string()),
            ).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            if !suffix.is_empty() {
                assert_eq!(zone_query["didDocumentMetadata"]["buckyos"]["docType"], "zone");
            }
            assert!(zone_query["didDocument"].is_null());
        }
        assert_eq!(typed["didDocumentMetadata"]["buckyos"]["latestIat"], device.iat);
        assert_eq!(typed["didDocumentMetadata"]["buckyos"]["docHash"],
            document_content_hash(&EncodedDocument::Jwt(jwt.clone())));
    }
    let mut invalid_zone = zone.clone();
    invalid_zone.devices.remove("ood1");
    registry.store().transact(|tx| {
        tx.put_document(&resolver_document_state(
            "alice", "zone", 9, DocumentStatus::Active,
            invalid_zone.encode(Some(&key)).unwrap().to_string().as_bytes(),
        ))
    }).unwrap();
    let (status, denied, _) = resolver_request(
        server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.alice?type=device"
    ).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(denied["didDocumentMetadata"]["buckyos"]["documentStatus"], "invalid");
    assert!(denied["didDocumentMetadata"]["buckyos"]["reason"].as_str().unwrap().contains("not a member"));
    assert!(denied["didDocument"].is_null());
    registry.store().transact(|tx| {
        tx.put_document(&resolver_document_state("alice", "zone", 10, DocumentStatus::Active, zone_jwt.as_bytes()))
    }).unwrap();
    let (device, _) = &devices[0];
    let mut rotated = device.clone();
    rotated.iat += 1;
    let (_, public) = generate_ed25519_key_pair();
    let mut value = serde_json::to_value(&rotated).unwrap();
    value["verificationMethod"][0]["publicKeyJwk"] = public;
    rotated = serde_json::from_value(value).unwrap();
    let EncodedDocument::Jwt(rotated_jwt) = rotated.encode(Some(&key)).unwrap() else {
        panic!()
    };
    registry
        .store()
        .transact(|tx| {
            tx.put_document(&resolver_document_state(
                "alice",
                "ood1",
                2,
                DocumentStatus::Active,
                rotated_jwt.as_bytes(),
            ))
        })
        .unwrap();
    let document = resolve_authority_current_device(&client, &device.id)
        .await
        .expect("authority-current rotated device document");
    assert_eq!(document, EncodedDocument::Jwt(rotated_jwt.clone()));

    for (slot, content) in [
        ("zone", zone_jwt.as_bytes().to_vec()),
        ("owner", serde_json::to_vec(&owner).unwrap()),
    ] {
        registry.store().transact(|tx| {
            tx.put_document(&resolver_document_state("alice", slot, 20, DocumentStatus::Revoked, &content))
        }).unwrap();
        let (status, denied, _) = resolver_request(
            server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.alice?type=device"
        ).await;
        assert_eq!(status, StatusCode::GONE);
        assert_eq!(denied["didDocumentMetadata"]["buckyos"]["sourceDocType"], slot);
        assert_eq!(denied["didDocumentMetadata"]["buckyos"]["sourceDocumentStatus"], "revoked");
        assert!(denied["didDocument"].is_null());
        registry.store().transact(|tx| {
            tx.put_document(&resolver_document_state("alice", slot, 21, DocumentStatus::Active, &content))
        }).unwrap();
    }

    registry.store().transact(|tx| {
        tx.put_name(&resolver_name_state("ood1.alice", NameStatus::Active))?;
        tx.put_document(&resolver_document_state("ood1.alice", "device", 1, DocumentStatus::Active, rotated_jwt.as_bytes()))
    }).unwrap();
    let (_, independent, _) = resolver_request(
        server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.alice?type=device"
    ).await;
    assert_eq!(independent["didDocumentMetadata"]["buckyos"]["sourceName"], "ood1.alice");
    assert_eq!(independent["didDocument"], rotated_jwt);
    registry.store().transact(|tx| {
        tx.put_document(&resolver_document_state("ood1.alice", "zone", 1, DocumentStatus::Active, rotated_jwt.as_bytes()))
    }).unwrap();
    let (status, mismatched, _) = resolver_request(
        server.as_ref(), Method::GET, "/1.0/identifiers/did:bns:ood1.alice?type=zone"
    ).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(mismatched["didDocumentMetadata"]["buckyos"]["documentStatus"], "invalid");
    assert!(mismatched["didDocumentMetadata"]["buckyos"]["reason"].as_str().unwrap().contains("requested zone"));
    assert!(mismatched["didDocument"].is_null());
    registry.store().transact(|tx| {
        tx.put_document(&resolver_document_state("ood1.alice", "device", 2, DocumentStatus::Missing, rotated_jwt.as_bytes()))
    }).unwrap();

    for status in [
        NameStatus::Active,
        NameStatus::Expired,
        NameStatus::Released,
        NameStatus::Tombstoned,
    ] {
        registry
            .store()
            .transact(|tx| tx.put_name(&resolver_name_state("ood1.alice", status)))
            .unwrap();
        assert!(resolve_authority_current_device(&client, &device.id).await.is_none());
    }
    for status in [
        DocumentStatus::Expired,
        DocumentStatus::Revoked,
        DocumentStatus::Missing,
    ] {
        registry
            .store()
            .transact(|tx| {
                tx.put_document(&resolver_document_state(
                    "alice",
                    "ood2",
                    2,
                    status,
                    devices[1].1.as_bytes(),
                ))
            })
            .unwrap();
        assert!(resolve_authority_current_device(&client, &devices[1].0.id).await.is_none());
    }
    handle.shutdown().await;
}

#[test]
fn did_resolver_rejects_device_identity_and_signature_mismatch() {
    use name_lib::*;
    let (pem, public) = generate_ed25519_key_pair();
    let keyfile = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(keyfile.path(), pem).unwrap();
    let key = load_private_key(keyfile.path()).unwrap();
    let did = DID::new("bns", "alice");
    let owner = OwnerDocument::new(
        did.clone(),
        "alice".into(),
        "Alice".into(),
        serde_json::from_value(public).unwrap(),
    );
    let mut value = serde_json::to_value(DeviceDocument::new_by_jwk(
        "ood1",
        owner.get_default_key().unwrap(),
    ))
    .unwrap();
    value["id"] = json!("did:bns:ood1.alice");
    value["owner"] = json!("did:bns:alice");
    value["zone_did"] = json!("did:bns:alice");
    value["verificationMethod"][0]["controller"] = json!("did:bns:ood1.alice");
    let device: DeviceDocument = serde_json::from_value(value.clone()).unwrap();
    let mut zone = ZoneDocument::new(did.clone(), did, owner.get_default_key().unwrap());
    zone.devices.insert("ood1".into(), device.clone());
    let EncodedDocument::Jwt(zone_jwt) = zone.encode(Some(&key)).unwrap() else {
        panic!()
    };
    let store = resolver_seeded_store();
    store
        .transact(|tx| {
            tx.put_document(&resolver_document_state(
                "alice",
                "owner",
                4,
                DocumentStatus::Active,
                &serde_json::to_vec(&owner).unwrap(),
            ))?;
            tx.put_document(&resolver_document_state(
                "alice",
                "zone",
                8,
                DocumentStatus::Active,
                zone_jwt.as_bytes(),
            ))?;
            Ok(())
        })
        .unwrap();
    let registry = CentralizedBnsRegistry::new(store);
    let zone_result = registry.resolve_document("alice", "zone").unwrap();
    let owner_result = registry.resolve_document("alice", "owner").unwrap();
    for field in ["id", "name", "owner", "zone_did"] {
        let mut bad = value.clone();
        bad[field] = if field == "name" {
            json!("ood2")
        } else {
            json!("did:bns:mallory")
        };
        let bad: DeviceDocument = serde_json::from_value(bad).unwrap();
        let EncodedDocument::Jwt(jwt) = bad.encode(Some(&key)).unwrap() else {
            panic!()
        };
        registry
            .store()
            .transact(|tx| {
                tx.put_document(&resolver_document_state(
                    "alice",
                    "ood1",
                    1,
                    DocumentStatus::Active,
                    jwt.as_bytes(),
                ))
            })
            .unwrap();
        let result = registry.resolve_document("alice", "ood1").unwrap();
        assert!(
            validate_device_slot(
                "ood1.alice",
                "ood1",
                "alice",
                &result,
                &zone_result,
                &owner_result
            )
            .is_err(),
            "{field}"
        );
    }
    let (other_pem, _) = generate_ed25519_key_pair();
    std::fs::write(keyfile.path(), other_pem).unwrap();
    let other_key = load_private_key(keyfile.path()).unwrap();
    let EncodedDocument::Jwt(jwt) = device.encode(Some(&other_key)).unwrap() else {
        panic!()
    };
    registry
        .store()
        .transact(|tx| {
            tx.put_document(&resolver_document_state(
                "alice",
                "ood1",
                1,
                DocumentStatus::Active,
                jwt.as_bytes(),
            ))
        })
        .unwrap();
    assert!(validate_device_slot(
        "ood1.alice",
        "ood1",
        "alice",
        &registry.resolve_document("alice", "ood1").unwrap(),
        &zone_result,
        &owner_result
    )
    .is_err());
}

#[tokio::test]
async fn did_resolver_defaults_to_zone_doc_type() {
    let server = resolver_contract_server();
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:alice").await;

    assert_eq!(status, StatusCode::OK);
    let buckyos = &body["didDocumentMetadata"]["buckyos"];
    assert_eq!(buckyos["docType"], "zone");
    let iat = body["didDocument"]["iat"].as_u64().unwrap();
    assert_eq!(buckyos["documentVersion"], iat);
    assert_eq!(body["didDocumentMetadata"]["versionId"], iat.to_string());
    assert_eq!(buckyos["registryVersion"], 7);
    assert_eq!(body["didDocument"]["oods"][0], "ood1");
}

#[tokio::test]
async fn did_resolver_versions_do_not_fall_back_to_registry_counter() {
    let registry = CentralizedBnsRegistry::new(resolver_seeded_store());
    let mut result = registry.resolve_document("alice", "owner").unwrap();
    for (content, iat, registry_version) in [
        (json!({"iat": 1751500000}), Some(1751500000u64), 3),
        (
            json!({"exp": 1751500000 + name_lib::DEFAULT_EXPIRE_TIME}),
            Some(1751500000),
            3,
        ),
        (json!({"id": "did:bns:alice"}), None, 3),
        (json!("invalid-jwt"), None, 3),
        (json!({}), None, 0),
        (json!({"iat": 0}), Some(0), 3),
    ] {
        result.document_state.document =
            DocumentRef::inline(serde_json::to_vec(&content).unwrap());
        result.document_state.version = registry_version;
        for status in [DocumentStatus::Active, DocumentStatus::Revoked] {
            let response = did_resolution_state_response("owner", status, Some(&result)).unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            let metadata = &body["didDocumentMetadata"];
            let buckyos = &metadata["buckyos"];
            if let Some(iat) = iat {
                assert_eq!(buckyos["documentVersion"], iat);
                assert_eq!(metadata["versionId"], iat.to_string());
            } else {
                assert!(buckyos.get("documentVersion").is_none());
                assert!(metadata.get("versionId").is_none());
            }
            if registry_version != 0 {
                assert_eq!(buckyos["registryVersion"], registry_version);
            } else {
                assert!(buckyos.get("registryVersion").is_none());
            }
            if status == DocumentStatus::Revoked {
                assert!(body["didDocument"].is_null());
            }
        }
    }
}

#[tokio::test]
async fn did_resolver_missing_document_is_authoritative_missing() {
    let server = resolver_contract_server();

    // Name exists but the doc_type was never published (DocumentNotFound).
    let (status, body, _) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=boot",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "missing"
    );
    assert_eq!(body["didDocumentMetadata"]["deactivated"], false);

    // Name never registered at all (NameNotFound) is also authoritative.
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:ghost?type=zone").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "missing"
    );
}

#[tokio::test]
async fn did_resolver_revoked_and_tombstoned_return_410_deactivated() {
    let server = resolver_contract_server();

    let (status, body, _) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=profile",
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "revoked"
    );
    assert_eq!(body["didDocumentMetadata"]["deactivated"], true);
    assert!(body["didDocument"].is_null());

    // Tombstoned name overrides the stored per-document status.
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:gone").await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "tombstoned"
    );
    assert_eq!(body["didDocumentMetadata"]["deactivated"], true);

    // ...including doc_types that were never published under it: the
    // DocumentNotFound projection error must not downgrade the destroyed
    // name to a 404 Missing that a later publish could overturn.
    let (status, body, _) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:gone?type=boot",
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "tombstoned"
    );
    assert_eq!(body["didDocumentMetadata"]["deactivated"], true);
}

#[tokio::test]
async fn did_resolver_non_bns_did_is_not_applicable() {
    let server = resolver_contract_server();
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:web:example.com").await;

    // Protocol §5 NotApplicable: 404 without `buckyos.documentStatus`,
    // which `BaseHttpProvider::parse_published_state_body` maps to Ok(None).
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_object());
    assert!(body["didDocumentMetadata"].get("buckyos").is_none());
}

/// `(version, previous_version, status, iat)` rows of one `(name, doc_type)`; an iat of 0
/// is a revocation marker without a document.
fn put_document_chain(store: &SqliteBnsRegistryStore, name: &str, doc_type: &str, rows: &[(u64, u64, DocumentStatus, u64)]) {
    store.transact(|tx| {
        for &(version, previous, status, iat) in rows {
            let content = if iat == 0 {
                Vec::new()
            } else {
                serde_json::to_vec(&resolver_identity_json(name, doc_type, iat)).unwrap()
            };
            let mut state = resolver_document_state(name, doc_type, version, status, &content);
            if iat == 0 {
                state.document = DocumentRef::new(ZERO_HASH, "", ZERO_HASH);
            }
            state.previous_version = previous;
            tx.put_document(&state)?;
        }
        Ok(())
    }).unwrap();
}

async fn version_query(server: &SqliteBnsServerHttpServer, did: &str, query: &str) -> (StatusCode, Value) {
    let (status, body, _) = resolver_request(server, Method::GET, &format!("/1.0/identifiers/{did}?{query}")).await;
    (status, body)
}

#[tokio::test]
async fn did_resolver_answers_version_queries_from_document_history() {
    let store = resolver_seeded_store();
    store.transact(|tx| {
        for name in ["carol", "dave", "erin"] {
            tx.put_name(&resolver_name_state(name, NameStatus::Active))?;
        }
        Ok(())
    }).unwrap();
    put_document_chain(&store, "carol", "owner", &[
        (1, 0, DocumentStatus::Active, 1000),
        (2, 1, DocumentStatus::Active, 2000),
    ]);
    // dave was released and registered again: the new lineage starts over.
    put_document_chain(&store, "dave", "owner", &[
        (1, 0, DocumentStatus::Active, 1000),
        (2, 0, DocumentStatus::Active, 3000),
    ]);
    // erin's first document was revoked before a new one was published.
    put_document_chain(&store, "erin", "owner", &[
        (1, 0, DocumentStatus::Active, 1000),
        (2, 1, DocumentStatus::Revoked, 0),
        (3, 2, DocumentStatus::Active, 3000),
    ]);
    let server = BnsContractHttpServer::from_contract_store(store, "http://127.0.0.1:1");

    for (time, selected) in [(1500, Some(1000)), (2000, Some(1000)), (2001, Some(2000)), (1000, None), (500, None)] {
        let (status, body) = version_query(&server, "did:bns:carol", &format!("type=owner&versionTime={time}")).await;
        assert_eq!(status, StatusCode::OK, "{time}");
        let buckyos = &body["didDocumentMetadata"]["buckyos"];
        assert_eq!(buckyos["documentStatus"], "active", "{time}");
        assert_eq!(buckyos["latestIat"], 2000, "{time}");
        assert_eq!(buckyos["documentVersion"], 2000, "{time}");
        assert_eq!(buckyos["boundaryConfirmed"], true, "{time}");
        match selected {
            Some(iat) => {
                assert_eq!(buckyos["selectedVersion"]["iat"], iat, "{time}");
                assert_eq!(buckyos["selectedVersion"]["published"], true, "{time}");
                assert_eq!(body["didDocument"]["iat"], iat, "{time}");
            }
            None => {
                assert!(buckyos["selectedVersion"].is_null(), "{time}");
                assert!(body["didDocument"].is_null(), "{time}");
            }
        }
    }
    let (_, body) = version_query(&server, "did:bns:carol", "type=owner&versionTime=1500").await;
    let v1 = EncodedDocument::JsonLd(body["didDocument"].clone());
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["selectedVersion"]["docHash"], document_content_hash(&v1));
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["selectedVersion"]["registryVersion"], 1);

    let (_, body) = version_query(&server, "did:bns:carol", "type=owner&versionId=1000").await;
    let selected = &body["didDocumentMetadata"]["buckyos"]["selectedVersion"];
    assert_eq!((selected["iat"].clone(), selected["published"].clone()), (json!(1000), json!(true)));
    assert_eq!(selected["docHash"], document_content_hash(&v1));
    assert!(body["didDocumentMetadata"]["buckyos"].get("boundaryConfirmed").is_none());
    let (_, body) = version_query(&server, "did:bns:carol", "type=owner&versionId=1500").await;
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["selectedVersion"], json!({"iat": 1500, "published": false}));
    assert!(body["didDocument"].is_null());

    for (name, time, selected) in [("dave", 2000, None), ("dave", 4000, Some(3000)), ("erin", 2000, None), ("erin", 4000, Some(3000))] {
        let (_, body) = version_query(&server, &format!("did:bns:{name}"), &format!("type=owner&versionTime={time}")).await;
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["selectedVersion"]["iat"], json!(selected), "{name} {time}");
    }

    // A type-level negative state answers version queries the same way as current ones.
    for (doc_type, expected) in [("profile", StatusCode::GONE), ("nothing", StatusCode::NOT_FOUND)] {
        let (status, body) = version_query(&server, "did:bns:alice", &format!("type={doc_type}&versionTime=1750000000")).await;
        assert_eq!(status, expected, "{doc_type}");
        assert!(body["didDocumentMetadata"]["buckyos"].get("selectedVersion").is_none(), "{doc_type}");
    }
    // `iat` is not a query parameter of the resolver API: the query is a current one.
    let (status, body) = version_query(&server, "did:bns:alice", "type=owner&iat=1750000000").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], "active");
    assert!(body["didDocumentMetadata"]["buckyos"].get("selectedVersion").is_none());
}

/// A device slot whose OOD was reinstalled (#823): the device key changed, the owner did not.
/// `slots[i]` is the `i`-th (device, Zone) JWT pair.
struct ReinstalledOod {
    owner: name_lib::OwnerDocument,
    iats: Vec<u64>,
    slots: Vec<(String, String)>,
}

impl ReinstalledOod {
    fn new(iats: &[u64]) -> Self {
        use name_lib::*;
        let (pem, public) = generate_ed25519_key_pair();
        let keyfile = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(keyfile.path(), pem).unwrap();
        let key = load_private_key(keyfile.path()).unwrap();
        let parent = DID::new("bns", "alice");
        let owner = OwnerDocument::new(parent.clone(), "alice".into(), "Alice".into(), serde_json::from_value(public).unwrap());
        let slots = iats.iter().map(|&iat| {
            let (_, device_key) = generate_ed25519_key_pair();
            let mut value = serde_json::to_value(DeviceDocument::new_by_jwk("ood1", serde_json::from_value(device_key).unwrap())).unwrap();
            value["id"] = json!("did:bns:ood1.alice");
            value["owner"] = json!("did:bns:alice");
            value["zone_did"] = json!("did:bns:alice");
            value["verificationMethod"][0]["controller"] = json!("did:bns:ood1.alice");
            let mut device: DeviceDocument = serde_json::from_value(value).unwrap();
            device.iat = iat;
            let mut zone = ZoneDocument::new(parent.clone(), parent.clone(), owner.get_default_key().unwrap());
            zone.iat = iat;
            zone.devices.insert("ood1".into(), device.clone());
            (
                device.encode(Some(&key)).unwrap().to_string(),
                zone.encode(Some(&key)).unwrap().to_string(),
            )
        }).collect();
        Self { owner, iats: iats.to_vec(), slots }
    }

    fn device_jwt(&self, index: usize) -> String {
        self.slots[index].0.clone()
    }

    fn publish(&self, store: &SqliteBnsRegistryStore) {
        store.transact(|tx| {
            tx.put_document(&resolver_document_state("alice", "owner", 4, DocumentStatus::Active, &serde_json::to_vec(&self.owner).unwrap()))?;
            // The seeded alice already has a Zone document at version 7, from an earlier lineage.
            for (index, (device, zone)) in self.slots.iter().enumerate() {
                for (slot, first, content) in [("ood1", 1, device), ("zone", 8, zone)] {
                    let version = first + index as u64;
                    let mut state = resolver_document_state("alice", slot, version, DocumentStatus::Active, content.as_bytes());
                    state.previous_version = if index == 0 { 0 } else { version - 1 };
                    tx.put_document(&state)?;
                }
            }
            Ok(())
        }).unwrap();
    }
}

#[tokio::test]
async fn did_resolver_device_slot_versions_follow_key_rotation() {
    use name_lib::*;
    let now = now_timestamp();
    let (t1, t2) = (now - 1000, now - 500);
    let ood = ReinstalledOod::new(&[t1, t2]);
    let store = resolver_seeded_store();
    ood.publish(&store);
    let registry = Arc::new(CentralizedBnsRegistry::new(store));
    let server = Arc::new(SqliteBnsIndexerHttpServer::from_registry(registry.clone()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = spawn_listener(listener, server.clone()).unwrap();
    let did = DID::new("bns", "ood1.alice");

    for (time, selected) in [(t1 + 10, Some(0)), (t2, Some(0)), (t2 + 1, Some(1)), (t1, None)] {
        let (status, body, _) = resolver_request(server.as_ref(), Method::GET,
            &format!("/1.0/identifiers/did:bns:ood1.alice?type=device&versionTime={time}")).await;
        assert_eq!(status, StatusCode::OK, "{time}");
        let buckyos = &body["didDocumentMetadata"]["buckyos"];
        assert_eq!(buckyos["documentStatus"], "active", "{time} {body}");
        assert_eq!(buckyos["latestIat"], t2, "{time}");
        assert_eq!(buckyos["docType"], "device", "{time}");
        match selected {
            Some(index) => {
                assert_eq!(body["didDocument"], ood.device_jwt(index), "{time}");
                assert_eq!(buckyos["selectedVersion"]["iat"], ood.iats[index], "{time}");
                assert_eq!(buckyos["slotVersions"]["device"]["registryVersion"], index + 1, "{time}");
                assert_eq!(buckyos["slotVersions"]["zone"]["registryVersion"], index + 8, "{time}");
                assert_eq!(buckyos["slotVersions"]["owner"]["registryVersion"], 4, "{time}");
            }
            None => assert!(buckyos["selectedVersion"].is_null() && body["didDocument"].is_null(), "{time}"),
        }
    }
    let (_, body, _) = resolver_request(server.as_ref(), Method::GET,
        &format!("/1.0/identifiers/did:bns:ood1.alice?type=device&versionId={t1}")).await;
    assert_eq!(body["didDocument"], ood.device_jwt(0));

    // name-client: a key signed before the reinstall resolves to the old device document,
    // a later one to the current document.
    let client = resolver_test_client(handle.local_addr());
    for (time, index) in [(t1 + 10, 0), (t2 + 1, 1)] {
        let revision = name_client::Revision::closest(time);
        let result = client.resolve_did_ex(&did, Some(DidDocType::Device), revision.clone(), remote_authority_opts()).await.unwrap();
        assert_eq!(name_client::select_or_error(&result, &revision).unwrap(), EncodedDocument::Jwt(ood.device_jwt(index)), "{time}");
    }

    // The owner's cut-off and the name's iat floor revoke the old device document.
    for cause in ["owner_cutoff", "iat_floor"] {
        registry.store().transact(|tx| {
            if cause == "owner_cutoff" {
                let mut owner = ood.owner.clone();
                owner.valid_iat = Some(t1);
                tx.put_document(&resolver_document_state("alice", "owner", 5, DocumentStatus::Active, &serde_json::to_vec(&owner).unwrap()))?;
            } else {
                tx.put_document(&resolver_document_state("alice", "owner", 6, DocumentStatus::Active, &serde_json::to_vec(&ood.owner).unwrap()))?;
                let mut state = tx.get_name("alice")?.unwrap();
                state.min_document_iat = t1 + 1;
                tx.put_name(&state)?;
            }
            Ok(())
        }).unwrap();
        let (status, body, _) = resolver_request(server.as_ref(), Method::GET,
            &format!("/1.0/identifiers/did:bns:ood1.alice?type=device&versionTime={}", t1 + 10)).await;
        assert_eq!(status, StatusCode::OK, "{cause}");
        assert!(body["didDocumentMetadata"]["buckyos"]["selectedVersion"].is_null(), "{cause}");
        assert!(body["didDocument"].is_null(), "{cause}");
        assert!(body["didResolutionMetadata"]["warnings"][0].as_str().unwrap().contains("revoked"), "{cause}");
        let (_, current, _) = resolver_request(server.as_ref(), Method::GET,
            &format!("/1.0/identifiers/did:bns:ood1.alice?type=device&versionTime={}", t2 + 1)).await;
        assert_eq!(current["didDocument"], ood.device_jwt(1), "{cause}");
        let client = resolver_test_client(handle.local_addr());
        let revision = name_client::Revision::closest(t1 + 10);
        let result = client.resolve_did_ex(&did, Some(DidDocType::Device), revision.clone(), remote_authority_opts()).await.unwrap();
        assert!(name_client::select_or_error(&result, &revision).is_err(), "{cause}");
    }
    handle.shutdown().await;
}

#[tokio::test]
async fn did_resolver_maps_bns_semantic_owner_to_did() {
    let server = resolver_contract_server();
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:team").await;

    assert_eq!(status, StatusCode::OK);
    let buckyos = &body["didDocumentMetadata"]["buckyos"];
    assert_eq!(buckyos["effectiveOwner"], "did:bns:alice");
}

#[tokio::test]
async fn did_resolver_reports_migrated_with_target() {
    let server = resolver_contract_server();
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:moved").await;

    assert_eq!(status, StatusCode::OK);
    let buckyos = &body["didDocumentMetadata"]["buckyos"];
    assert_eq!(buckyos["documentStatus"], "migrated");
    assert_eq!(buckyos["migrationTarget"], "did:bns:alice");
}

#[tokio::test]
async fn did_resolver_reports_expired_document() {
    let server = resolver_contract_server();
    let (status, body, _) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=old",
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "expired"
    );
    // Expired still returns the last known content for policy fallback.
    assert_eq!(body["didDocument"]["id"], "did:bns:alice");
}

#[tokio::test]
async fn contract_projection_derives_name_and_document_expiry() {
    let handler = BnsContractServerHandler::new(resolver_seeded_store(), "http://127.0.0.1:1");

    let state = handler.query_name_state("lapsed").await.unwrap().unwrap();
    assert_eq!(state.status, NameStatus::Expired);
    assert!(!state.standard_transfer_enabled);
    let owner_error = handler.resolve_owner("lapsed").await.unwrap_err();
    assert!(owner_error.is_registry_code("NAME_NOT_FOUND"));

    let result = handler.resolve_document("lapsed", "zone").await.unwrap();
    assert_eq!(result.status, DocumentStatus::Expired);
    assert_eq!(result.document_state.status, DocumentStatus::Active);

    let document_expired = handler.resolve_document("alice", "old").await.unwrap();
    assert_eq!(document_expired.status, DocumentStatus::Expired);
    assert_eq!(
        document_expired.document_state.status,
        DocumentStatus::Active
    );
}

#[tokio::test]
async fn did_resolver_reports_expired_name() {
    let server = resolver_contract_server();
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:lapsed?type=zone").await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "expired"
    );
    assert_eq!(body["didDocument"]["id"], "did:bns:lapsed");
}

#[tokio::test]
async fn did_resolver_serves_jwt_documents_as_string() {
    let server = resolver_contract_server();
    let (status, body, _) = resolver_request(
        &server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=jwt-doc",
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["didResolutionMetadata"]["contentType"],
        "application/did+jwt"
    );
    assert!(body["didDocument"].is_string());
}

#[tokio::test]
async fn did_resolver_rejects_malformed_did_and_query() {
    let server = resolver_contract_server();

    for uri in [
        "/1.0/identifiers/not-a-did",
        "/1.0/identifiers/did:bns:INVALID",
        "/1.0/identifiers/did:bns:alice?type=NotAType",
        "/1.0/identifiers/did:bns:alice?type=owner&type=zone",
        "/1.0/identifiers/did:bns:alice?type=device&versionId=abc",
        "/1.0/identifiers/did:bns:alice?versionTime=",
        "/1.0/identifiers/did:bns:alice?versionId=1&versionTime=2",
        "/1.0/identifiers/did:bns:alice?versionId=1&versionId=2",
    ] {
        let (status, body, _) = resolver_request(&server, Method::GET, uri).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "uri {uri}");
        // Malformed requests must not carry an authoritative negative state.
        assert!(body["didDocumentMetadata"].get("buckyos").is_none());
    }
}

#[tokio::test]
async fn did_resolver_owner_inconsistency_is_invalid_in_both_adapters() {
    for (projected_device, indexer) in [(false, false), (false, true), (true, false), (true, true)] {
        let store = resolver_seeded_store();
        let mut document = resolver_identity_json("alice", "owner", 1751500000);
        document["owner"] = json!("did:bns:bob");
        store.transact(|tx| {
            tx.put_document(&resolver_document_state(
                "alice", "owner", 4, DocumentStatus::Active,
                &serde_json::to_vec(&document).unwrap(),
            ))?;
            tx.put_document(&resolver_document_state(
                "alice", "ood1", 1, DocumentStatus::Active, b"device-slot",
            ))
        }).unwrap();
        let server: Box<dyn HttpServer> = if indexer {
            Box::new(SqliteBnsIndexerHttpServer::from_registry(Arc::new(CentralizedBnsRegistry::new(store))))
        } else {
            Box::new(BnsContractHttpServer::from_contract_store(store, "http://127.0.0.1:1"))
        };
        let uri = if projected_device {
            "/1.0/identifiers/did:bns:ood1.alice?type=device"
        } else {
            "/1.0/identifiers/did:bns:alice?type=owner"
        };
        let (status, body, _) = resolver_request(server.as_ref(), Method::GET, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], "invalid");
        assert!(body["didDocumentMetadata"]["buckyos"]["reason"].as_str().unwrap().contains("effective owner"));
        assert!(body["didDocument"].is_null());
    }
}

#[tokio::test]
async fn did_resolver_terminal_state_outranks_invalid_owner_body() {
    for (name_status, document_status, expected) in [
        (NameStatus::Active, DocumentStatus::Revoked, "revoked"),
        (NameStatus::Tombstoned, DocumentStatus::Active, "tombstoned"),
    ] {
        for indexer in [false, true] {
            let store = resolver_seeded_store();
            store.transact(|tx| {
                tx.put_name(&resolver_name_state("alice", name_status))?;
                tx.put_document(&resolver_document_state(
                    "alice", "owner", 4, document_status, br#"{"owner":"did:bns:bob"}"#,
                ))
            }).unwrap();
            let server: Box<dyn HttpServer> = if indexer {
                Box::new(SqliteBnsIndexerHttpServer::from_registry(Arc::new(CentralizedBnsRegistry::new(store))))
            } else {
                Box::new(BnsContractHttpServer::from_contract_store(store, "http://127.0.0.1:1"))
            };
            let (status, body, _) = resolver_request(server.as_ref(), Method::GET,
                "/1.0/identifiers/did:bns:alice?type=owner").await;
            assert_eq!(status, StatusCode::GONE);
            assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], expected);
            assert!(body["didDocument"].is_null());
        }
    }
}

#[tokio::test]
async fn did_resolver_rejects_unparseable_builtin_document() {
    let store = resolver_seeded_store();
    store.transact(|tx| tx.put_document(&resolver_document_state(
        "alice", "owner", 4, DocumentStatus::Active, br#"{"id":"did:bns:alice","iat":1751500000}"#,
    ))).unwrap();
    let server = SqliteBnsIndexerHttpServer::from_registry(Arc::new(CentralizedBnsRegistry::new(store)));
    let (status, body, _) = resolver_request(&server, Method::GET,
        "/1.0/identifiers/did:bns:alice?type=owner").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], "invalid");
    assert!(body["didDocumentMetadata"]["buckyos"]["reason"].as_str().unwrap().contains("parse"));
    assert!(body["didDocument"].is_null());
}

#[tokio::test]
async fn did_resolver_corrupt_upstream_hash_cannot_anchor_owner_in_name_client() {
    // Normal SQLite rejects a bad hash on write. Inject it at the API boundary.
    let registry = CentralizedBnsRegistry::new(resolver_seeded_store());
    let mut result = registry.resolve_document("alice", "owner").unwrap();
    result.document_state.document.content_hash = format!("0x{}", "00".repeat(32));
    let server = Arc::new(BnsContractHttpServer::new(ResolverApiStub(Some(result))));
    let (status, body, _) = resolver_request(server.as_ref(), Method::GET,
        "/1.0/identifiers/did:bns:alice?type=owner").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["didDocumentMetadata"]["buckyos"]["documentStatus"], "invalid");
    assert!(body["didDocumentMetadata"]["buckyos"]["reason"].as_str().unwrap().contains("hash"));
    assert!(body["didDocument"].is_null());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = spawn_listener(listener, server).unwrap();
    let client = resolver_test_client(handle.local_addr());
    assert!(resolve_current(&client, &DID::new("bns", "alice"), Some(name_lib::DidDocType::Owner),
        remote_authority_opts()).await.is_err());
    handle.shutdown().await;
}

#[tokio::test]
async fn did_resolver_default_uses_active_types_and_reports_ambiguity() {
    for indexer in [false, true] {
        let store = resolver_seeded_store();
        store.transact(|tx| {
            for name in ["onlyowner", "ambiguous", "noneactive"] {
                tx.put_name(&resolver_name_state(name, NameStatus::Active))?;
                tx.put_document(&resolver_document_state(name, "owner", 1, DocumentStatus::Active,
                    &serde_json::to_vec(&resolver_identity_json(name, "owner", 1751500000)).unwrap()))?;
            }
            tx.put_name(&resolver_name_state("onlycustom", NameStatus::Active))?;
            tx.put_document(&resolver_document_state("onlycustom", "profile", 1,
                DocumentStatus::Active, br#"{"business":"custom-content"}"#))?;
            for (name, slot, version, status, expiry) in [
                ("onlyowner", "zone", 1, DocumentStatus::Revoked, 0),
                ("onlyowner", "zone", 2, DocumentStatus::Active, 1),
                ("onlyowner", "profile", 1, DocumentStatus::Active, 0),
                ("onlyowner", "profile", 2, DocumentStatus::Revoked, 0),
                ("ambiguous", "profile", 1, DocumentStatus::Active, 0),
                ("noneactive", "owner", 2, DocumentStatus::Revoked, 0),
            ] {
                let mut document = resolver_document_state(name, slot, version, status, br#"{"iat":1751500000}"#);
                document.expire_at = expiry;
                tx.put_document(&document)?;
            }
            Ok(())
        }).unwrap();
        let server: Box<dyn HttpServer> = if indexer {
            Box::new(SqliteBnsIndexerHttpServer::from_registry(Arc::new(CentralizedBnsRegistry::new(store))))
        } else { Box::new(BnsContractHttpServer::from_contract_store(store, "http://127.0.0.1:1")) };
        let (status, body, _) = resolver_request(server.as_ref(), Method::GET,
            "/1.0/identifiers/did:bns:onlyowner").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["didDocumentMetadata"]["buckyos"]["docType"], "owner");
        let (status, custom, _) = resolver_request(server.as_ref(), Method::GET,
            "/1.0/identifiers/did:bns:onlycustom").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(custom["didDocumentMetadata"]["buckyos"]["docType"], "profile");
        assert_eq!(custom["didDocument"]["business"], "custom-content");
        let (status, ambiguous, _) = resolver_request(server.as_ref(), Method::GET,
            "/1.0/identifiers/did:bns:ambiguous").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(ambiguous["didResolutionMetadata"]["error"], "ambiguousDocType");
        assert!(ambiguous["didDocument"].is_null());
        let (status, missing, _) = resolver_request(server.as_ref(), Method::GET,
            "/1.0/identifiers/did:bns:noneactive").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(missing["didDocumentMetadata"]["buckyos"].get("docType").is_none());
        let (status, multi, _) = resolver_request(server.as_ref(), Method::GET,
            "/1.0/identifiers/did:bns:alice").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(multi["didDocumentMetadata"]["buckyos"]["docType"], "zone");
        assert!(multi["didResolutionMetadata"]["warnings"].as_array().is_some_and(|v| !v.is_empty()));
    }
}

/// Stub API whose read path fails like a broken upstream dependency.
struct ResolverApiStub(Option<ResolveResult>);

#[async_trait]
impl BnsIndexerApi for ResolverApiStub {
    async fn active_document_types(&self, _name: &str) -> BnsClientResult<Vec<String>> {
        self.0.as_ref().map(|_| vec!["owner".to_string()])
            .ok_or_else(|| BnsClientError::Transport("indexer down".to_string()))
    }

    async fn query_name_state(&self, _name: &str) -> BnsClientResult<Option<NameState>> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn resolve_owner(&self, _name: &str) -> BnsClientResult<OwnerResolution> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn get_authority_set(&self, _name: &str) -> BnsClientResult<AuthoritySetState> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn get_authority_key(
        &self,
        _name: &str,
        _kid: &str,
    ) -> BnsClientResult<Option<AuthorityKey>> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn resolve_document(
        &self,
        _name: &str,
        _doc_type: &str,
    ) -> BnsClientResult<ResolveResult> {
        self.0.clone().ok_or_else(|| BnsClientError::Transport("indexer down".to_string()))
    }
    async fn get_document_version(
        &self,
        _name: &str,
        _doc_type: &str,
        _version: u64,
    ) -> BnsClientResult<Option<DocumentState>> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn list_events(
        &self,
        _from_seq: u64,
        _limit: usize,
    ) -> BnsClientResult<Vec<EventLogRecord>> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
    async fn latest_checkpoint(&self) -> BnsClientResult<Option<LogCheckpoint>> {
        Err(BnsClientError::Transport("indexer down".to_string()))
    }
}

#[tokio::test]
async fn did_resolver_dependency_failure_is_5xx_not_missing() {
    // Protocol §5's hardest rule: an unavailable upstream must never be
    // presented as an authoritative negative state (missing/revoked).
    let server = BnsContractHttpServer::new(ResolverApiStub(None));
    let (status, body, _) =
        resolver_request(&server, Method::GET, "/1.0/identifiers/did:bns:alice?type=owner").await;

    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body["didDocumentMetadata"].get("buckyos").is_none());
    let (status, body, _) = resolver_request(
        &server, Method::GET, "/1.0/identifiers/did:bns:alice",
    ).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body["didDocumentMetadata"].get("buckyos").is_none());
}

#[tokio::test]
async fn did_resolver_options_and_indexer_server_route() {
    // OPTIONS preflight mirrors the RPC endpoints (CORS + 204).
    let contract_server = resolver_contract_server();
    let (status, _, headers) = resolver_request(
        &contract_server,
        Method::OPTIONS,
        "/1.0/identifiers/did:bns:alice",
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(headers.contains_key(http::header::ACCESS_CONTROL_ALLOW_ORIGIN));

    // The indexer flavour of the server exposes the same binding.
    let indexer_server = resolver_indexer_server();
    let (status, body, _) = resolver_request(
        &indexer_server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=owner",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "active"
    );

    // The registry path reports never-published docs as status=Missing
    // instead of an error; both must surface the same 404 verdict.
    let (status, body, _) = resolver_request(
        &indexer_server,
        Method::GET,
        "/1.0/identifiers/did:bns:alice?type=boot",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "missing"
    );

    // ...and both flavours answer tombstoned for unpublished doc_types
    // under a destroyed name (the contract flavour reaches it through the
    // DocumentNotFound error path, the registry flavour through the
    // Missing placeholder + name-status override).
    let (status, body, _) = resolver_request(
        &indexer_server,
        Method::GET,
        "/1.0/identifiers/did:bns:gone?type=boot",
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert_eq!(
        body["didDocumentMetadata"]["buckyos"]["documentStatus"],
        "tombstoned"
    );
}
