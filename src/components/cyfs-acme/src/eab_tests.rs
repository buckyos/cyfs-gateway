use super::*;
use crate::EabConfig;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde_json::{Value, json};

fn config(root: &Path, server: &MockAcme) -> CertManagerConfig {
    let mut config = test_config(root, server);
    let path = root.join("eab.json");
    std::fs::write(
        &path,
        json!({"keyId":"binding-id", "b64MacKey":B64.encode([0xfb;32])}).to_string(),
    )
    .unwrap();
    config.eab = Some(EabConfig {
        credential_path: path,
    });
    config
}

fn decode(value: &Value) -> Value {
    serde_json::from_slice(&B64.decode(value.as_str().unwrap()).unwrap()).unwrap()
}

#[tokio::test]
async fn eab_binds_the_outer_jwk_and_reuses_the_account_on_restart() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(2);
    let config = config(temp.path(), &server);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    test_stub(&manager, "example.com")
        .order_inner(&mut None)
        .await
        .unwrap();

    let request = server.state.account_requests.lock().unwrap()[0].clone();
    let outer = decode(&request["protected"]);
    let payload = decode(&request["payload"]);
    let binding = &payload["externalAccountBinding"];
    assert_eq!(
        decode(&binding["protected"]),
        json!({
            "kid": "binding-id", "alg":"HS256", "url":format!("{}/account",server.url)
        })
    );
    assert_eq!(decode(&binding["payload"]), outer["jwk"]);
    assert_eq!(outer["jwk"]["kty"], "RSA");
    assert!(outer.get("nonce").is_some());
    let input = format!(
        "{}.{}",
        binding["protected"].as_str().unwrap(),
        binding["payload"].as_str().unwrap()
    );
    let key = PKey::hmac(&[0xfb; 32]).unwrap();
    let expected = openssl::sign::Signer::new(MessageDigest::sha256(), &key)
        .unwrap()
        .sign_oneshot_to_vec(input.as_bytes())
        .unwrap();
    assert_eq!(binding["signature"], B64.encode(expected));

    let account = manager.acme_client.account();
    let kid = account.kid().unwrap();
    let public_key = account.key().public_key_to_der().unwrap();
    assert_eq!(kid, format!("{}/account/1", server.url));
    drop(manager);
    std::fs::remove_file(&config.eab.as_ref().unwrap().credential_path).unwrap();
    let after = AcmeCertManager::create(config).await.unwrap();
    assert_eq!(after.acme_client.account().kid().unwrap(), kid);
    assert_eq!(
        after
            .acme_client
            .account()
            .key()
            .public_key_to_der()
            .unwrap(),
        public_key
    );
    test_stub(&after, "other.example.com")
        .order_inner(&mut None)
        .await
        .unwrap();
    assert_eq!(server.state.account_requests.lock().unwrap().len(), 1);
    assert_eq!(server.orders(), 2);
}

#[tokio::test]
async fn eab_recovers_a_lost_response_without_reusing_the_secret() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(1);
    server
        .state
        .lose_registration_response
        .store(true, Ordering::SeqCst);
    let config = config(temp.path(), &server);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    assert!(
        test_stub(&manager, "example.com")
            .order_inner(&mut None)
            .await
            .is_err()
    );
    assert_eq!(server.orders(), 0);
    drop(manager);
    std::fs::remove_file(&config.eab.as_ref().unwrap().credential_path).unwrap();
    let after = AcmeCertManager::create(config).await.unwrap();
    test_stub(&after, "example.com")
        .order_inner(&mut None)
        .await
        .unwrap();
    let requests = server.state.account_requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        decode(&requests[1]["payload"]),
        json!({"onlyReturnExisting":true})
    );
    assert_eq!(
        decode(&requests[0]["protected"])["jwk"],
        decode(&requests[1]["protected"])["jwk"]
    );
}

#[tokio::test]
async fn eab_errors_do_not_leak_credentials_or_cache_an_unregistered_directory() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(1);
    let config = config(temp.path(), &server);
    let path = &config.eab.as_ref().unwrap().credential_path;
    let valid = std::fs::read(path).unwrap();
    std::fs::write(path, r#"{"keyId":"id","b64MacKey":"!do-not-log!"}"#).unwrap();
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    let stub = test_stub(&manager, "example.com");
    let error = stub.order_inner(&mut None).await.unwrap_err();
    assert!(!format!("{error:?}").contains("do-not-log"));
    assert!(server.state.account_requests.lock().unwrap().is_empty());
    assert_eq!(server.orders(), 0);
    std::fs::write(path, valid).unwrap();
    stub.order_inner(&mut None).await.unwrap();
    assert_eq!(server.orders(), 1);
    assert!(manager.acme_client.account().kid().is_some());
}

#[tokio::test]
async fn eab_isolates_directories_and_leaves_the_legacy_account_intact() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let legacy = test_config(temp.path(), &server);
    let manager = AcmeCertManager::create(legacy.clone()).await.unwrap();
    server.order_gate.add_permits(1);
    test_stub(&manager, "example.com")
        .order_inner(&mut None)
        .await
        .unwrap();
    let request = server.state.account_requests.lock().unwrap()[0].clone();
    assert!(
        decode(&request["payload"])
            .get("externalAccountBinding")
            .is_none()
    );
    let path = Path::new(&legacy.keystore_path).join("acme_account.json");
    let original = std::fs::read(&path).unwrap();
    let mut config = config(temp.path(), &server);
    let one = AcmeCertManager::create(config.clone()).await.unwrap();
    config.acme_server = "https://other.example/directory".into();
    let two = AcmeCertManager::create(config.clone()).await.unwrap();
    let key = |m: &AcmeCertManagerRef| m.acme_client.account().key().public_key_to_der().unwrap();
    assert_ne!(key(&manager), key(&one));
    assert_ne!(key(&one), key(&two));
    assert_eq!(original, std::fs::read(&path).unwrap());
    config.acme_server = "http://insecure.example/directory".into();
    assert!(AcmeCertManager::create(config).await.is_err());
}

#[tokio::test]
async fn eab_never_overwrites_an_unreadable_account_or_stores_the_mac_key() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let config = config(temp.path(), &server);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    drop(manager);
    let path = std::fs::read_dir(&config.keystore_path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("acme_eab_")
        })
        .unwrap();
    let data = std::fs::read_to_string(&path).unwrap();
    assert!(!data.contains(&B64.encode([0xfb; 32])));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    let broken = r#"{"email":"test@example.com","key":"bad PEM"}"#;
    std::fs::write(&path, broken).unwrap();
    assert!(AcmeCertManager::create(config).await.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), broken);
}
