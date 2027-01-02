use super::*;
use crate::test_acme::MockAcme;
use cyfs_identity_cert::{
    PreparedCertificate, clear_manual_mark, install_acme_certificate, install_manual_certificates,
};
use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509Builder, X509NameBuilder};
use std::sync::atomic::Ordering;

fn test_config(temp: &Path, server: &MockAcme) -> CertManagerConfig {
    CertManagerConfig {
        account: Some("test@example.com".to_string()),
        acme_server: format!("{}/directory", server.url),
        keystore_path: temp.join("acme").to_string_lossy().into_owned(),
        identity_manager: Some(AcmeIdentityConfig {
            public_root_path: Some(temp.join("identity").to_string_lossy().into_owned()),
            security_root_path: Some(temp.join("security").to_string_lossy().into_owned()),
        }),
        ..CertManagerConfig::default()
    }
}

fn test_stub(manager: &AcmeCertManagerRef, domain: &str) -> CertStub {
    let item = AcmeItem::new(domain.to_string(), ChallengeType::Http01, None);
    CertStub::new(
        item.clone(),
        Path::new(&manager.config.keystore_path).join(sanitize_path_component(domain)),
        item.identity_roots(&manager.config.identity_manager)
            .unwrap(),
        manager.acme_client.clone(),
        manager.responder.lock().unwrap().clone().unwrap(),
        manager.config.renew_before_expiry,
    )
}

fn install_test_cert(stub: &CertStub, valid_days: i64) {
    let lifetime = chrono::Duration::days(valid_days);
    install_aged_cert(stub, lifetime, lifetime);
}

// A certificate of `lifetime` that expires in `left`.
fn install_aged_cert(stub: &CertStub, lifetime: chrono::Duration, left: chrono::Duration) {
    let primary = stub.inner.acme_item.primary();
    let domain = &primary.host;
    let not_after = chrono::Utc::now() + left;
    let (cert, key) = generate_test_cert_between(domain, not_after - lifetime, not_after);
    install_acme_certificate(
        &stub.inner.identity_roots,
        stub.identity_for(primary),
        domain,
        &stub.inner.work_dir,
        &cert,
        &key,
        chrono::Duration::days(7),
    )
    .unwrap();
}

async fn wait_until(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("ACME test condition timed out");
}

#[tokio::test]
async fn concurrent_managers_issue_once_per_domain() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let config = test_config(temp.path(), &server);
    let first = AcmeCertManager::create(config.clone()).await.unwrap();
    let second = AcmeCertManager::create(config).await.unwrap();
    let domains = ["example.com", "*.example.com"];
    for manager in [&first, &second] {
        for domain in domains {
            // Repeated registration and periodic checks must share the
            // same work, including across a configuration reload.
            for _ in 0..3 {
                manager
                    .add_acme_item(AcmeItem::new(
                        domain.to_string(),
                        ChallengeType::Http01,
                        None,
                    ))
                    .unwrap();
            }
        }
        manager.check_all_certs().unwrap();
    }
    wait_until(|| server.orders() >= 2).await;
    server.order_gate.add_permits(100);
    wait_until(|| {
        [&first, &second].iter().all(|manager| {
            domains.iter().all(|domain| {
                manager
                    .get_cert_by_host(domain)
                    .unwrap()
                    .get_cert()
                    .is_some()
            })
        })
    })
    .await;
    assert_eq!(
        server.orders(),
        2,
        "one order for the apex and one for the wildcard"
    );
    for domain in domains {
        let first_cert = first.get_cert_by_host(domain).unwrap().get_cert().unwrap();
        let second_cert = second.get_cert_by_host(domain).unwrap().get_cert().unwrap();
        assert_eq!(first_cert.cert, second_cert.cert);
    }
}

#[tokio::test]
async fn repeated_group_registration_rejects_conflicting_identity_roots() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let config = test_config(temp.path(), &server);
    let group = AcmeItem::new_group(
        vec![
            AcmeHostMember::new("example.com", None),
            AcmeHostMember::new("*.example.com", None),
        ],
        ChallengeType::Dns01,
        Some(serde_json::json!({ "dns_provider": "sn-dns" })),
        config.identity_manager.clone(),
    )
    .unwrap();
    let manager = AcmeCertManager::create(config).await.unwrap();
    manager.add_acme_item(group.clone()).unwrap();
    manager.add_acme_item(group.clone()).unwrap();
    let inherited = group.clone().with_identity(None, None);
    manager.add_acme_item(inherited).unwrap();

    let other_roots = test_config(&temp.path().join("other"), &server).identity_manager;
    let conflict = group.with_identity(None, other_roots);
    assert!(manager.add_acme_item(conflict).is_err());
}

#[tokio::test]
async fn start_order_reuses_installed_cert_and_renews_only_inside_window() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    install_test_cert(&stub, 90);
    stub.start_order().await.unwrap();
    assert!(stub.get_cert().is_some());
    assert_eq!(server.orders(), 0);

    install_aged_cert(&stub, chrono::Duration::days(90), chrono::Duration::days(3));
    stub.start_order().await.unwrap();
    assert_eq!(server.orders(), 1);
    // A later check must load the renewal instead of ordering again.
    stub.start_order().await.unwrap();
    assert_eq!(server.orders(), 1);
}

#[test]
fn a_third_of_the_lifetime_is_left_for_renewing() {
    let (days, hours) = (chrono::Duration::days, chrono::Duration::hours);
    for (lifetime, configured, expected) in [
        (days(90), None, days(30)),
        (days(64), None, hours(512)),
        (days(45), None, days(15)),
        (hours(160), None, chrono::Duration::minutes(3200)),
        (days(90), Some(days(7)), days(7)),
        (days(90), Some(days(0)), days(0)),
        (days(90), Some(days(89)), days(89)),
        (days(90), Some(days(90)), days(30)),
        (hours(160), Some(days(7)), chrono::Duration::minutes(3200)),
    ] {
        assert_eq!(
            CertStub::renewal_period(configured, lifetime),
            expected,
            "{lifetime} {configured:?}"
        );
    }
}

#[tokio::test]
async fn the_renewal_window_follows_the_certificate_unless_configured() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let mut config = test_config(temp.path(), &server);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    let stub = test_stub(&manager, "window.example.com");
    let (days, hours) = (chrono::Duration::days, chrono::Duration::hours);
    for lifetime in [days(90), days(64), days(45), hours(160)] {
        install_aged_cert(&stub, lifetime, lifetime / 3 + hours(1));
        assert_eq!(
            stub.refresh_cert().unwrap(),
            CertCheck::Current,
            "{lifetime}"
        );
        install_aged_cert(&stub, lifetime, lifetime / 3 - hours(1));
        assert_eq!(
            stub.refresh_cert().unwrap(),
            CertCheck::OrderNeeded,
            "{lifetime}"
        );
        assert!(stub.get_cert().is_some());
    }

    config.renew_before_expiry = Some(days(7));
    let configured = AcmeCertManager::create(config).await.unwrap();
    let configured = test_stub(&configured, "window.example.com");
    for (left, expected) in [
        (days(20), CertCheck::Current),
        (days(7) + hours(1), CertCheck::Current),
        (days(7) - hours(1), CertCheck::OrderNeeded),
    ] {
        install_aged_cert(&configured, days(90), left);
        assert_eq!(configured.refresh_cert().unwrap(), expected, "{left}");
    }

    let fullchain = stub
        .inner
        .identity_roots
        .x509_paths("window.example.com", IdentityUsage::Server)
        .unwrap()
        .fullchain;
    std::fs::write(fullchain, "broken").unwrap();
    assert_eq!(stub.refresh_cert().unwrap(), CertCheck::OrderNeeded);
    assert!(stub.get_cert().is_none());
    assert_eq!(server.orders(), 0);
}

#[tokio::test]
async fn the_issued_certificate_records_its_renewal_period() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "issued.example.com");
    stub.start_order().await.unwrap();
    let installed = stub.status().installed.unwrap();
    let paths = stub
        .inner
        .identity_roots
        .x509_paths("issued.example.com", IdentityUsage::Server)
        .unwrap();
    let metadata: Value =
        serde_json::from_slice(&std::fs::read(paths.metadata).unwrap()).unwrap();
    assert_eq!(
        metadata["renewal"]["renew_before"],
        format!("PT{}S", (installed.not_after - installed.not_before) / 3)
    );
}

async fn wait_for_one_installation(stub: &CertStub, server: &MockAcme) {
    wait_until(|| {
        let worker = stub.inner.handle.lock().unwrap();
        server.orders() > 1 || worker.as_ref().unwrap().is_finished()
    })
    .await;
    assert_eq!(server.orders(), 1);
    assert_eq!(stub.status().last_error, None);
}

// The CA backdates a 24-hour certificate by an hour. Its 25-hour validity
// allows a 24-hour renewal window which the fresh certificate is already in.
async fn check_backdated_certificate(item: AcmeItem) {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.backdated_day.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(1);
    let mut config = test_config(temp.path(), &server);
    config.renew_before_expiry = Some(chrono::Duration::days(1));
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    let member_count = item.members().len();
    manager.add_acme_item(item.clone()).unwrap();

    let stub = manager.get_cert_by_host("example.com").unwrap();
    wait_for_one_installation(&stub, &server).await;
    let statuses = manager.cert_statuses();
    assert_eq!(statuses.len(), member_count);
    for status in statuses {
        assert_eq!(status.state, AcmeCertState::Ready);
        let cert = status.installed.unwrap();
        assert_eq!(cert.not_after - cert.not_before, 25 * 3600);
        let member = manager.get_cert_by_host(&status.host).unwrap();
        assert!(member.get_cert().is_some());
    }
    drop(stub);
    drop(manager);

    // A restart must keep the original renewal deadline, not place another order.
    let reloaded = AcmeCertManager::create(config).await.unwrap();
    reloaded.add_acme_item(item).unwrap();
    let stub = reloaded.get_cert_by_host("example.com").unwrap();
    wait_for_one_installation(&stub, &server).await;
    assert_eq!(stub.status().state, AcmeCertState::Ready);
}

#[tokio::test]
async fn a_new_certificate_inside_the_renewal_window_is_installed_once() {
    let item = AcmeItem::new("example.com".into(), ChallengeType::Http01, None);
    check_backdated_certificate(item).await;
}

#[tokio::test]
async fn a_group_inside_the_renewal_window_is_installed_once() {
    let members = vec![
        AcmeHostMember::new("example.com", None),
        AcmeHostMember::new("*.example.com", None),
    ];
    let group = AcmeItem::new_group(members, ChallengeType::Dns01, None, None).unwrap();
    check_backdated_certificate(group).await;
}

// Retry delays in the order they were chosen, each listed once.
async fn retry_delays(stub: &CertStub, time: Duration) -> Vec<u64> {
    let mut delays = Vec::new();
    let end = tokio::time::Instant::now() + time;
    stub.load_cert();
    while tokio::time::Instant::now() < end {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut_part = stub.inner.mut_part.lock().unwrap();
        if let (Some(error), Some(retry_at)) = (&mut_part.last_error, mut_part.next_retry_at) {
            let delay = retry_at - error.at;
            if delays.last() != Some(&delay) {
                delays.push(delay);
            }
        }
    }
    stub.cancel_load();
    delays
}

#[tokio::test(start_paused = true)]
async fn renewing_early_is_retried_less_often() {
    let temp = tempfile::tempdir().unwrap();
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let manager = AcmeCertManager::create(CertManagerConfig {
        acme_server: format!("http://{closed_port}/directory"),
        keystore_path: temp.path().join("acme").to_string_lossy().into_owned(),
        identity_manager: Some(AcmeIdentityConfig {
            public_root_path: Some(temp.path().join("identity").to_string_lossy().into_owned()),
            security_root_path: Some(
                temp.path().join("security").to_string_lossy().into_owned(),
            ),
        }),
        ..CertManagerConfig::default()
    })
    .await
    .unwrap();
    let day = chrono::Duration::days(1);
    for (domain, left, expected) in [
        (
            "early.example.com",
            Some(day * 29),
            vec![30, 60, 120, 240, 480, 960, 1920, 3600],
        ),
        (
            "late.example.com",
            Some(day / 2),
            vec![30, 60, 120, 240, 480, 600],
        ),
        ("none.example.com", None, vec![30, 60, 120, 240, 480, 600]),
    ] {
        let stub = test_stub(&manager, domain);
        if let Some(left) = left {
            install_aged_cert(&stub, day * 90, left);
        }
        let delays = retry_delays(&stub, Duration::from_secs(4 * 3600)).await;
        assert_eq!(delays, expected, "{domain}");
    }
}

#[tokio::test]
async fn installation_retry_reuses_downloaded_certificate() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    // A file where the state directory belongs forces installation to fail
    // after the ACME server has already issued and returned the certificate.
    std::fs::write(&stub.inner.work_dir, "blocked").unwrap();
    let mut issued_cert = None;
    assert!(stub.order_inner(&mut issued_cert).await.is_err());
    assert!(issued_cert.is_some());
    assert_eq!(server.orders(), 1);
    std::fs::remove_file(&stub.inner.work_dir).unwrap();
    stub.order_inner(&mut issued_cert).await.unwrap();
    assert_eq!(server.orders(), 1);
    assert!(stub.get_cert().is_some());
    assert!(stub.load_identity_cert_info().unwrap().is_some());
}

#[tokio::test]
async fn waiting_renewal_serves_existing_certificate_only_until_expiry() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    install_aged_cert(&stub, chrono::Duration::days(90), chrono::Duration::days(3));
    let mut guards = Vec::new();
    for lock in &stub.inner.order_locks {
        guards.push(lock.lock().await);
    }
    let _guards = guards;
    stub.load_cert();
    wait_until(|| stub.get_cert().is_some()).await;
    {
        let mut state = stub.inner.mut_part.lock().unwrap();
        assert!(matches!(state.state, CertState::Renewing(_)));
        let info = state.certificates.get_mut("example.com").unwrap();
        info.expires = chrono::Utc::now() - chrono::Duration::seconds(1);
    }
    assert!(stub.get_cert().is_none());
    assert_eq!(server.orders(), 0);
    stub.cancel_load();
}

#[tokio::test]
async fn dropping_manager_cancels_inflight_order() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    manager
        .add_acme_item(AcmeItem::new(
            "example.com".to_string(),
            ChallengeType::Http01,
            None,
        ))
        .unwrap();
    let stub = manager.get_cert_by_host("example.com").unwrap();
    let weak_stub = Arc::downgrade(&stub.inner);
    wait_until(|| server.orders() == 1).await;
    drop(stub);
    drop(manager);
    wait_until(|| weak_stub.upgrade().is_none()).await;
    // Cancellation must also release the shared lock for the next manager.
    let lock = cert_order_lock("example.com");
    assert!(lock.try_lock().is_ok());
}

#[tokio::test(start_paused = true)]
async fn retry_wait_honors_deadline_and_observes_external_certificate() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    let start = tokio::time::Instant::now();
    assert!(
        stub.wait_for_retry(Duration::from_secs(3600), false)
            .await
            .unwrap()
            == RetryWait::Elapsed
    );
    assert!(start.elapsed() >= Duration::from_secs(3600));

    let start = tokio::time::Instant::now();
    let (loaded, ()) = tokio::join!(
        stub.wait_for_retry(Duration::from_secs(3600), false),
        async {
            tokio::time::sleep(Duration::from_secs(10)).await;
            install_test_cert(&stub, 90);
        }
    );
    assert_eq!(loaded.unwrap(), RetryWait::Superseded);
    assert!(start.elapsed() < Duration::from_secs(3600));
    assert!(stub.get_cert().is_some());
    assert_eq!(server.orders(), 0);
}

#[test]
fn install_acme_certificate_writes_active_files() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let work_dir = temp.path().join("state").join("acme").join("example.com");
    let (cert, key) = generate_test_cert("example.com", 90);
    let paths = roots
        .x509_paths("example.com", IdentityUsage::Server)
        .unwrap();
    let keyref_path = paths.keyref.as_ref().unwrap();
    std::fs::create_dir_all(keyref_path.parent().unwrap()).unwrap();
    std::fs::write(keyref_path, "stale keyref").unwrap();

    install_acme_certificate(
        &roots,
        "example.com",
        "example.com",
        &work_dir,
        &cert,
        &key,
        chrono::Duration::days(7),
    )
    .unwrap();

    assert!(paths.cert.exists());
    assert!(paths.chain.exists());
    assert!(paths.fullchain.exists());
    assert!(paths.metadata.exists());
    assert!(paths.private_key.exists());
    assert!(!keyref_path.exists());
}

#[test]
fn install_acme_certificate_rejects_san_mismatch_without_overwrite() {
    let temp = tempfile::tempdir().unwrap();
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let work_dir = temp.path().join("state").join("acme").join("example.com");
    let (cert, key) = generate_test_cert("example.com", 90);

    install_acme_certificate(
        &roots,
        "example.com",
        "example.com",
        &work_dir,
        &cert,
        &key,
        chrono::Duration::days(7),
    )
    .unwrap();
    let paths = roots
        .x509_paths("example.com", IdentityUsage::Server)
        .unwrap();
    let old_fullchain = std::fs::read(&paths.fullchain).unwrap();

    let (wrong_cert, wrong_key) = generate_test_cert("other.example.com", 90);
    let result = install_acme_certificate(
        &roots,
        "example.com",
        "example.com",
        &work_dir,
        &wrong_cert,
        &wrong_key,
        chrono::Duration::days(7),
    );

    assert!(result.is_err());
    assert_eq!(std::fs::read(&paths.fullchain).unwrap(), old_fullchain);
}

fn install_manual(stub: &CertStub, valid_days: u32) {
    let domain = &stub.inner.acme_item.primary().host;
    let (fullchain_pem, key_pem) = generate_test_cert(domain, valid_days);
    install_manual_certificates(
        &stub.inner.identity_roots,
        &[PreparedCertificate {
            host: domain.clone(),
            fullchain_pem,
            key_pem,
        }],
    )
    .unwrap();
}

fn installed_fingerprint(stub: &CertStub) -> String {
    stub.status().installed.unwrap().fingerprint
}

#[tokio::test]
async fn manual_certificate_is_neither_ordered_nor_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(100);
    let config = test_config(temp.path(), &server);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    let stub = test_stub(&manager, "example.com");
    // Inside the renewal window already.
    install_manual(&stub, 3);
    let fingerprint = installed_fingerprint(&stub);

    stub.load_cert();
    wait_until(|| stub.get_cert().is_some()).await;
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    let status = stub.status();
    assert_eq!(status.state, AcmeCertState::Manual);
    assert_eq!((status.last_error, status.next_retry_at), (None, None));
    assert_eq!(status.installed.unwrap().manager, Some(CertManager::Manual));
    assert_eq!(server.orders(), 0);

    // Expired: not served any more, still nobody else's to replace.
    {
        let mut mut_part = stub.inner.mut_part.lock().unwrap();
        assert!(matches!(mut_part.state, CertState::Manual));
        let info = mut_part.certificates.get_mut("example.com").unwrap();
        info.expires = chrono::Utc::now() - chrono::Duration::seconds(1);
    }
    assert!(stub.get_cert().is_none());
    assert_eq!(installed_fingerprint(&stub), fingerprint);
    // Unusable on disk.
    let key = stub
        .inner
        .identity_roots
        .x509_paths("example.com", IdentityUsage::Server)
        .unwrap()
        .private_key;
    std::fs::write(key, "broken").unwrap();
    assert_eq!(stub.refresh_cert().unwrap(), CertCheck::Manual);
    assert!(stub.get_cert().is_none());
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    assert_eq!(stub.status().state, AcmeCertState::Manual);
    assert_eq!(server.orders(), 0);

    // Other hosts of the same manager are not affected.
    manager
        .add_acme_item(AcmeItem::new(
            "*.example.com".to_string(),
            ChallengeType::Http01,
            None,
        ))
        .unwrap();
    let wildcard = manager.get_cert_by_host("*.example.com").unwrap();
    wait_until(|| wildcard.get_cert().is_some()).await;
    assert_eq!(wildcard.status().state, AcmeCertState::Ready);
    assert_eq!(server.orders(), 1);
    stub.cancel_load();
}

#[tokio::test]
async fn clearing_the_manual_mark_lets_acme_issue() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    // Valid far beyond the renewal window.
    install_manual(&stub, 3650);
    let manual = installed_fingerprint(&stub);
    stub.load_cert();
    wait_until(|| stub.status().state == AcmeCertState::Manual).await;
    assert_eq!(server.orders(), 0);

    clear_manual_mark(&stub.inner.identity_roots, "example.com").unwrap();
    wait_until(|| installed_fingerprint(&stub) != manual).await;
    wait_until(|| stub.status().state == AcmeCertState::Ready).await;
    assert_eq!(
        stub.status().installed.unwrap().manager,
        Some(CertManager::Acme)
    );
    stub.start_order().await.unwrap();
    assert_eq!(server.orders(), 1, "issued once, not on every check");
}

#[tokio::test]
async fn an_upload_during_an_order_is_not_overwritten() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    stub.load_cert();
    wait_until(|| server.orders() == 1).await;
    assert_eq!(stub.status().state, AcmeCertState::Ordering);
    install_manual(&stub, 90);
    let manual = installed_fingerprint(&stub);
    assert_eq!(stub.status().state, AcmeCertState::Manual);
    server.order_gate.add_permits(100);
    wait_until(|| {
        stub.inner
            .order_locks
            .iter()
            .all(|lock| lock.try_lock().is_ok())
    })
    .await;
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    assert_eq!(installed_fingerprint(&stub), manual);
    assert_eq!(server.orders(), 1);
    stub.cancel_load();
}

#[tokio::test]
async fn status_keeps_the_last_error_until_a_certificate_is_there() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.fail_orders.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    manager
        .add_acme_item(AcmeItem::new(
            "example.com".to_string(),
            ChallengeType::Http01,
            None,
        ))
        .unwrap();
    let status = || manager.cert_statuses().remove(0);
    wait_until(|| status().last_error.is_some()).await;
    let failed = status();
    assert_eq!(failed.state, AcmeCertState::Ordering);
    assert!(
        failed
            .last_error
            .as_ref()
            .unwrap()
            .message
            .contains("test issuance limit"),
        "{failed:?}"
    );
    let wait = failed.next_retry_at.unwrap() - failed.last_error.unwrap().at;
    assert!((3600..=3601).contains(&wait), "Retry-After is honored");
    assert!(failed.installed.is_none());

    let stub = manager.get_cert_by_host("example.com").unwrap();
    stub.cancel_load();
    assert_eq!(status().state, AcmeCertState::None);
    server.state.fail_orders.store(false, Ordering::SeqCst);
    stub.load_cert();
    wait_until(|| status().state == AcmeCertState::Ready).await;
    let ready = status();
    assert_eq!((ready.last_error, ready.next_retry_at), (None, None));
    assert_eq!(ready.installed.unwrap().manager, Some(CertManager::Acme));
}

#[test]
fn being_offline_and_limits_that_pass_are_no_refusals() {
    let http = |status: u16| -> anyhow::Error {
        AcmeHttpError::of(reqwest::StatusCode::from_u16(status).unwrap()).into()
    };
    for status in [429, 500, 503] {
        assert!(!CertStub::counts_as_refused(&http(status)), "{status}");
    }
    for status in [400, 403] {
        assert!(CertStub::counts_as_refused(&http(status)), "{status}");
    }
    assert!(CertStub::counts_as_refused(&anyhow::anyhow!(
        "Authorization failed: no TXT record"
    )));
}

#[tokio::test]
async fn an_unreachable_server_is_no_refusal() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let error = reqwest::get(format!("http://{closed}/")).await.unwrap_err();
    let error = anyhow::Error::new(error).context("get acme directory failed");
    assert!(!CertStub::counts_as_refused(&error));
}

#[tokio::test]
async fn refused_too_often_it_stops_until_it_is_asked_to_go_on() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.refuse_orders.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(1000);
    let config = test_config(temp.path(), &server);
    let item = || AcmeItem::new("example.com".to_string(), ChallengeType::Http01, None);
    let manager = AcmeCertManager::create(config.clone()).await.unwrap();
    manager.add_acme_item(item()).unwrap();
    let status = |manager: &AcmeCertManagerRef| manager.cert_statuses().remove(0);
    wait_until(|| status(&manager).last_error.is_some()).await;
    assert_eq!(status(&manager).state, AcmeCertState::Ordering);
    assert!(status(&manager).next_retry_at.is_some());
    let stub = manager.get_cert_by_host("example.com").unwrap();
    {
        let mut mut_part = stub.inner.mut_part.lock().unwrap();
        assert_eq!(mut_part.refused_orders, 1);
        mut_part.refused_orders = MAX_REFUSED_ORDERS - 1;
    }
    // One more attempt, now.
    stub.inner.restart.notify_one();
    wait_until(|| status(&manager).state == AcmeCertState::Stopped).await;
    assert_eq!(status(&manager).next_retry_at, None);
    assert!(status(&manager).last_error.is_some());
    let orders = server.orders();
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    manager.check_all_certs().unwrap();
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    assert_eq!(server.orders(), orders, "no periodic check goes on");

    // Neither does a restart of the gateway.
    drop(stub);
    drop(manager);
    let manager = AcmeCertManager::create(config).await.unwrap();
    manager.add_acme_item(item()).unwrap();
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 5).await;
    assert_eq!(status(&manager).state, AcmeCertState::Stopped);
    assert!(status(&manager).last_error.is_some());
    assert_eq!(server.orders(), orders);

    assert!(!manager.restart_cert("other.example"));
    server.state.refuse_orders.store(false, Ordering::SeqCst);
    assert!(manager.restart_cert("Example.com"));
    wait_until(|| status(&manager).state == AcmeCertState::Ready).await;
    assert!(status(&manager).last_error.is_none());
    let left = Path::new(&manager.config.keystore_path)
        .join("example.com")
        .join(REFUSED_ORDERS_FILE);
    assert!(!left.exists());
}

#[tokio::test]
async fn an_uploaded_certificate_ends_the_stop() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.refuse_orders.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    stub.inner.mut_part.lock().unwrap().refused_orders = MAX_REFUSED_ORDERS;
    stub.load_cert();
    tokio::time::sleep(MANUAL_CHECK_INTERVAL * 3).await;
    assert_eq!(stub.status().state, AcmeCertState::Stopped);
    assert_eq!(server.orders(), 0);
    install_test_cert(&stub, 90);
    wait_until(|| stub.status().state == AcmeCertState::Ready).await;
    assert_eq!(stub.inner.mut_part.lock().unwrap().refused_orders, 0);
}

#[tokio::test]
async fn issuing_in_the_background_is_awaited() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.issue_later.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(100);
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    let stub = test_stub(&manager, "example.com");
    stub.start_order().await.unwrap();
    assert!(stub.get_cert().is_some());
    assert_eq!(server.orders(), 1);
}

/// Records by name, changed value by value.
#[derive(Default)]
struct FakeDns {
    records: Mutex<HashMap<String, Vec<String>>>,
    propagates: std::sync::atomic::AtomicBool,
    propagation_checks: Mutex<Vec<String>>,
    propagation_gate: Option<tokio::sync::Semaphore>,
}

impl FakeDns {
    fn values(&self, name: &str) -> Vec<String> {
        self.records
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or_default()
    }
}

struct FakeDnsFactory(Arc<FakeDns>);

#[async_trait::async_trait]
impl DnsProviderFactory for FakeDnsFactory {
    async fn create(
        &self,
        _acme_mgr: Weak<AcmeCertManager>,
        _params: serde_json::Value,
    ) -> Result<DnsProviderRef> {
        let dns = self.0.clone();
        Ok(Arc::new(
            move |op: String, domain: String, value: String| {
                let dns = dns.clone();
                async move {
                    let mut records = dns.records.lock().unwrap();
                    let values = records.entry(domain).or_default();
                    match op.as_str() {
                        "add_challenge" => values.push(value),
                        "del_challenge" => values.retain(|known| *known != value),
                        _ => return Err(anyhow::anyhow!("unexpected operation {op}")),
                    }
                    Ok(())
                }
            },
        ))
    }

    async fn wait_propagation(&self, domain: &str, key_hash: &str) -> Result<()> {
        assert!(self.0.values(domain).iter().any(|value| value == key_hash));
        self.0
            .propagation_checks
            .lock()
            .unwrap()
            .push(key_hash.to_owned());
        if let Some(gate) = &self.0.propagation_gate {
            gate.acquire().await.unwrap().forget();
        }
        if self.0.propagates.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{domain} is not visible in time"))
        }
    }
}

async fn dns_manager(
    temp: &Path,
    server: &MockAcme,
    provider: &str,
    dns: &Arc<FakeDns>,
) -> AcmeCertManagerRef {
    server.state.dns_challenges.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(100);
    AcmeCertManager::register_dns_provider_factory(
        provider,
        Arc::new(FakeDnsFactory(dns.clone())),
    );
    let mut config = test_config(temp, server);
    config.dns_providers = Some(HashMap::from([(
        provider.to_string(),
        serde_json::json!({}),
    )]));
    let manager = AcmeCertManager::create(config).await.unwrap();
    for domain in ["example.com", "*.example.com"] {
        manager
            .add_acme_item(AcmeItem::new(
                domain.to_string(),
                ChallengeType::Dns01,
                Some(serde_json::json!({ "dns_provider": provider })),
            ))
            .unwrap();
    }
    manager
}

async fn dns_group_manager(
    temp: &Path,
    server: &MockAcme,
    provider: &str,
    dns: &Arc<FakeDns>,
) -> AcmeCertManagerRef {
    server.validation_gate.add_permits(100);
    dns_group_awaiting_validation(temp, server, provider, dns).await
}

async fn dns_group_awaiting_validation(
    temp: &Path,
    server: &MockAcme,
    provider: &str,
    dns: &Arc<FakeDns>,
) -> AcmeCertManagerRef {
    server.state.dns_challenges.store(true, Ordering::SeqCst);
    server.order_gate.add_permits(100);
    AcmeCertManager::register_dns_provider_factory(
        provider,
        Arc::new(FakeDnsFactory(dns.clone())),
    );
    let mut config = test_config(temp, server);
    config.dns_providers = Some(HashMap::from([(
        provider.to_string(),
        serde_json::json!({}),
    )]));
    let manager = AcmeCertManager::create(config).await.unwrap();
    let members = ["example.com", "*.example.com"]
        .iter()
        .map(|host| AcmeHostMember::new(*host, None))
        .collect();
    manager
        .add_acme_item(
            AcmeItem::new_group(
                members,
                ChallengeType::Dns01,
                Some(serde_json::json!({ "dns_provider": provider })),
                None,
            )
            .unwrap(),
        )
        .unwrap();
    manager
}

#[tokio::test]
async fn grouped_dns_publishes_both_values_before_waiting_and_validating() {
    const NAME: &str = "_acme-challenge.example.com";
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns {
        propagation_gate: Some(tokio::sync::Semaphore::new(0)),
        ..Default::default()
    });
    dns.propagates.store(true, Ordering::SeqCst);
    let manager = dns_group_manager(temp.path(), &server, "test-group-propagation", &dns).await;

    // A resolver can cache this first answer for both authorizations.
    wait_until(|| !dns.propagation_checks.lock().unwrap().is_empty()).await;
    let values = dns.values(NAME);
    assert_eq!(values.len(), 2);
    assert_ne!(values[0], values[1]);
    // Both waits must start without either completing (one shared TTL window).
    wait_until(|| dns.propagation_checks.lock().unwrap().len() == 2).await;
    let checked = dns.propagation_checks.lock().unwrap().clone();
    assert!(values.iter().all(|value| checked.contains(value)));
    assert_eq!(server.validations(), 0);
    dns.propagation_gate.as_ref().unwrap().add_permits(2);
    wait_until(|| {
        dns.values(NAME).is_empty()
            && manager
                .cert_statuses()
                .iter()
                .all(|s| s.state == AcmeCertState::Ready)
    })
    .await;
    assert_eq!(server.validations(), 2);
    assert_eq!(server.orders(), 1);
}

#[tokio::test]
async fn grouped_dns_propagation_failure_cleans_all_values_without_validation() {
    const NAME: &str = "_acme-challenge.example.com";
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    // The first value is visible. Hold the second until we can fail its check.
    let dns = Arc::new(FakeDns {
        propagation_gate: Some(tokio::sync::Semaphore::new(1)),
        ..Default::default()
    });
    dns.propagates.store(true, Ordering::SeqCst);
    dns.records
        .lock()
        .unwrap()
        .insert(NAME.into(), vec!["unrelated".into()]);
    let manager = dns_group_manager(temp.path(), &server, "test-group-timeout", &dns).await;
    wait_until(|| dns.propagation_checks.lock().unwrap().len() == 2).await;
    assert_eq!(dns.values(NAME).len(), 3);
    assert_eq!(server.validations(), 0);
    dns.propagates.store(false, Ordering::SeqCst);
    dns.propagation_gate.as_ref().unwrap().add_permits(1);
    wait_until(|| {
        manager
            .cert_statuses()
            .iter()
            .all(|s| s.last_error.is_some())
    })
    .await;
    wait_until(|| dns.values(NAME) == ["unrelated"]).await;
    assert_eq!(server.validations(), 0);
    assert_eq!(server.orders(), 1);
}

#[tokio::test]
async fn dropping_a_group_during_propagation_cancels_both_waits_and_cleans_up() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns {
        propagation_gate: Some(tokio::sync::Semaphore::new(0)),
        ..Default::default()
    });
    let manager = dns_group_manager(temp.path(), &server, "test-drop-propagation", &dns).await;
    wait_until(|| dns.propagation_checks.lock().unwrap().len() == 2).await;
    drop(manager);
    wait_until(|| dns.values("_acme-challenge.example.com").is_empty()).await;
    assert_eq!(server.validations(), 0);
}

#[tokio::test]
async fn dropping_a_group_during_validation_removes_only_its_txt_values() {
    const NAME: &str = "_acme-challenge.example.com";
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    dns.records
        .lock()
        .unwrap()
        .insert(NAME.into(), vec!["unrelated".into()]);
    let manager =
        dns_group_awaiting_validation(temp.path(), &server, "test-group-drop", &dns).await;

    wait_until(|| server.validations_waiting() == 1).await;
    assert_eq!(dns.values(NAME).len(), 3);
    drop(manager);
    wait_until(|| dns.values(NAME) == ["unrelated"]).await;
}

#[tokio::test]
async fn a_group_gets_one_order_and_one_certificate() {
    const NAME: &str = "_acme-challenge.example.com";
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let manager = dns_group_manager(temp.path(), &server, "test-group-one", &dns).await;

    wait_until(|| {
        manager
            .cert_statuses()
            .iter()
            .all(|status| status.state == AcmeCertState::Ready)
    })
    .await;
    assert_eq!(server.orders(), 1);

    let statuses = manager.cert_statuses();
    assert_eq!(statuses.len(), 2);
    let installed = statuses
        .iter()
        .map(|status| status.installed.clone().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(installed[0].fingerprint, installed[1].fingerprint);
    for certificate in &installed {
        assert!(certificate.dns_names.contains(&"example.com".to_string()));
        assert!(certificate.dns_names.contains(&"*.example.com".to_string()));
    }

    let primary = manager.get_cert_by_host("example.com").unwrap();
    let wildcard = manager.get_cert_by_host("*.example.com").unwrap();
    assert!(primary.get_cert().is_some());
    assert!(wildcard.get_cert().is_some());
    assert!(manager.get_cert_by_host("sub.example.com").is_some());
    assert!(manager.get_cert_by_host("other.example").is_none());
    assert!(manager.restart_cert("*.example.com"));

    wait_until(|| dns.values(NAME).is_empty()).await;
}

#[tokio::test]
async fn a_group_serves_the_same_certificate_for_both_tls_names() {
    use openssl::ssl::{SslConnector, SslMethod};
    use openssl::x509::verify::X509VerifyFlags;
    use std::io;

    // Exchange TLS records directly between the OpenSSL client and rustls.
    #[derive(Debug)]
    struct Server(rustls::ServerConnection);

    impl io::Read for Server {
        fn read(&mut self, mut buf: &mut [u8]) -> io::Result<usize> {
            self.0.write_tls(&mut buf)
        }
    }

    impl io::Write for Server {
        fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
            let n = self.0.read_tls(&mut buf)?;
            self.0.process_new_packets().map_err(io::Error::other)?;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let manager = dns_group_manager(temp.path(), &server, "test-group-sni", &dns).await;
    let apex = manager.get_cert_by_host("example.com").unwrap();
    wait_until(|| apex.get_cert().is_some()).await;
    assert_eq!(server.orders(), 1);
    let key = apex.get_cert().unwrap();

    // Trust the mock leaf directly and let the client verify each hostname.
    let mut client = SslConnector::builder(SslMethod::tls()).unwrap();
    let store = client.cert_store_mut();
    store
        .add_cert(X509::from_der(&key.cert[0]).unwrap())
        .unwrap();
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN).unwrap();
    let client = client.build();
    #[allow(deprecated)]
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(manager);
    let config = Arc::new(config);
    for host in ["example.com", "sub.example.com"] {
        let peer = Server(rustls::ServerConnection::new(config.clone()).unwrap());
        let tls = client.connect(host, peer).unwrap();
        assert!(!tls.get_ref().0.is_handshaking());
        let cert = tls.ssl().peer_certificate().unwrap();
        assert_eq!(cert.to_der().unwrap(), key.cert[0].as_ref());
    }
}

#[tokio::test]
async fn a_shared_identity_must_cover_each_member() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let manager = AcmeCertManager::create(test_config(temp.path(), &server))
        .await
        .unwrap();
    install_test_cert(&test_stub(&manager, "example.com"), 90);
    let members = vec![
        AcmeHostMember::new("example.com", Some("did:web:example.com".into())),
        AcmeHostMember::new("*.example.com", Some("did:web:example.com".into())),
    ];
    manager
        .add_acme_item(AcmeItem::new_group(members, ChallengeType::Dns01, None, None).unwrap())
        .unwrap();

    // Pause the new order to inspect what each name serves during migration.
    let apex = manager.get_cert_by_host("example.com").unwrap();
    let sub = manager.get_cert_by_host("sub.example.com").unwrap();
    wait_until(|| server.orders() == 1).await;
    let old = apex.get_cert().unwrap();
    assert_eq!(
        certificate_summary(&old.cert[0]).unwrap().dns_names,
        ["example.com"]
    );
    assert!(sub.get_cert().is_none());

    server.order_gate.add_permits(1);
    wait_for_one_installation(&apex, &server).await;
    let issued = sub.get_cert().unwrap();
    assert_ne!(issued.cert, old.cert);
    assert_eq!(apex.get_cert().unwrap().cert, issued.cert);
    let names = certificate_summary(&issued.cert[0]).unwrap().dns_names;
    assert!(names.iter().any(|n| n == "example.com"));
    assert!(names.iter().any(|n| n == "*.example.com"));
}

#[tokio::test]
async fn a_group_resumes_installation_after_restart_without_a_new_order() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let wildcard = roots
        .x509_paths("*.example.com", IdentityUsage::Server)
        .unwrap();
    let blocked_dir = wildcard.private_key.parent().unwrap();
    std::fs::create_dir_all(blocked_dir.parent().unwrap()).unwrap();
    std::fs::write(blocked_dir, "block installation of the second member").unwrap();

    let manager = dns_group_manager(temp.path(), &server, "test-group-resume", &dns).await;
    let stub = manager.get_cert_by_host("example.com").unwrap();
    wait_until(|| stub.status().last_error.is_some()).await;
    let first = installed_certificate(&roots, "example.com")
        .unwrap()
        .unwrap();
    assert!(
        installed_certificate(&roots, "*.example.com")
            .unwrap()
            .is_none()
    );
    let pending_path = stub.pending_group_certificate_path().unwrap();
    assert!(pending_path.is_file());
    assert_eq!(server.orders(), 1);
    stub.cancel_load();
    drop(manager);

    std::fs::remove_file(blocked_dir).unwrap();
    // Even with an independently valid certificate restored for the other
    // member, the group still has a shared installation to finish.
    let (old_cert, old_key) = generate_test_cert("*.example.com", 90);
    install_acme_certificate(
        &roots,
        "*.example.com",
        "*.example.com",
        pending_path.parent().unwrap(),
        &old_cert,
        &old_key,
        chrono::Duration::days(7),
    )
    .unwrap();
    let manager = dns_group_manager(temp.path(), &server, "test-group-resume", &dns).await;
    wait_until(|| {
        !pending_path.exists()
            && manager
                .cert_statuses()
                .iter()
                .all(|status| status.state == AcmeCertState::Ready)
    })
    .await;

    let second = installed_certificate(&roots, "*.example.com")
        .unwrap()
        .unwrap();
    assert_eq!(second.fingerprint, first.fingerprint);
    assert_eq!(server.orders(), 1);
    assert!(!pending_path.exists());
}

#[tokio::test]
async fn existing_host_certificates_are_merged_on_the_next_order() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let roots = IdentityRoots::new(
        temp.path().join("identity"),
        temp.path().join("security"),
    );
    let seed_work = temp.path().join("seed");
    std::fs::create_dir_all(&seed_work).unwrap();
    for host in ["example.com", "*.example.com"] {
        let (cert, key) = generate_test_cert(host, 90);
        install_acme_certificate(
            &roots,
            host,
            host,
            &seed_work,
            &cert,
            &key,
            chrono::Duration::days(7),
        )
        .unwrap();
    }

    let manager = dns_group_manager(temp.path(), &server, "test-group-merge", &dns).await;
    wait_until(|| {
        manager
            .cert_statuses()
            .iter()
            .all(|status| status.state == AcmeCertState::Ready)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(server.orders(), 0, "valid per-host certificates are kept");
    let before = manager.cert_statuses();
    assert_ne!(
        before[0].installed.as_ref().unwrap().fingerprint,
        before[1].installed.as_ref().unwrap().fingerprint
    );
    for (member, host) in [
        ("example.com", "example.com"),
        ("*.example.com", "sub.example.com"),
    ] {
        let installed = installed_certificate(&roots, member).unwrap().unwrap();
        let served = manager.get_cert_by_host(host).unwrap().get_cert().unwrap();
        assert_eq!(
            certificate_summary(&served.cert[0]).unwrap().fingerprint,
            installed.fingerprint
        );
    }

    // The wildcard is still usable, but it alone has entered its renewal window.
    let now = chrono::Utc::now();
    let (cert, key) = generate_test_cert_between(
        "*.example.com",
        now - chrono::Duration::days(87),
        now + chrono::Duration::days(3),
    );
    install_acme_certificate(
        &roots,
        "*.example.com",
        "*.example.com",
        &seed_work,
        &cert,
        &key,
        chrono::Duration::days(7),
    )
    .unwrap();
    manager.check_all_certs().unwrap();
    wait_until(|| server.orders() == 1).await;
    wait_until(|| {
        let statuses = manager.cert_statuses();
        let fingerprints = statuses
            .iter()
            .filter_map(|status| {
                status
                    .installed
                    .as_ref()
                    .map(|certificate| certificate.fingerprint.clone())
            })
            .collect::<Vec<_>>();
        fingerprints.len() == 2 && fingerprints[0] == fingerprints[1]
    })
    .await;
    let after = manager.cert_statuses();
    assert_eq!(
        after[0].installed.as_ref().unwrap().fingerprint,
        after[1].installed.as_ref().unwrap().fingerprint
    );
    assert_eq!(server.orders(), 1);
}

#[tokio::test]
async fn manual_member_is_excluded_and_can_rejoin_the_group() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (fullchain_pem, key_pem) = generate_test_cert("example.com", 90);
    install_manual_certificates(
        &roots,
        &[PreparedCertificate {
            host: "example.com".into(),
            fullchain_pem,
            key_pem,
        }],
    )
    .unwrap();
    let manual = installed_certificate(&roots, "example.com")
        .unwrap()
        .unwrap();

    let manager = dns_group_manager(temp.path(), &server, "test-group-manual", &dns).await;
    wait_until(|| {
        manager.cert_statuses().iter().any(|status| {
            status.host == "*.example.com" && status.state == AcmeCertState::Ready
        })
    })
    .await;
    let wildcard = installed_certificate(&roots, "*.example.com")
        .unwrap()
        .unwrap();
    assert_eq!(wildcard.dns_names, ["*.example.com"]);
    assert_eq!(
        installed_certificate(&roots, "example.com")
            .unwrap()
            .unwrap(),
        manual
    );
    assert_eq!(server.orders(), 1);

    clear_manual_mark(&roots, "example.com").unwrap();
    assert!(manager.restart_cert("example.com"));
    wait_until(|| {
        server.orders() == 2
            && manager.cert_statuses().iter().all(|status| {
                status.state == AcmeCertState::Ready
                    && status.installed.as_ref().is_some_and(|cert| {
                        cert.dns_names.len() == 2 && cert.manager == Some(CertManager::Acme)
                    })
            })
    })
    .await;
}

#[tokio::test]
async fn a_refused_group_order_counts_when_only_one_member_needs_a_certificate() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    server.state.refuse_orders.store(true, Ordering::SeqCst);
    let roots = IdentityRoots::new(temp.path().join("identity"), temp.path().join("security"));
    let (cert, key) = generate_test_cert("example.com", 90);
    install_acme_certificate(
        &roots,
        "example.com",
        "example.com",
        temp.path(),
        &cert,
        &key,
        chrono::Duration::days(7),
    )
    .unwrap();

    let manager = dns_group_manager(
        temp.path(),
        &server,
        "test-group-refusal",
        &Arc::new(FakeDns::default()),
    )
    .await;
    let apex = manager.get_cert_by_host("example.com").unwrap();
    wait_until(|| apex.status().last_error.is_some()).await;
    assert_eq!(apex.inner.mut_part.lock().unwrap().refused_orders, 1);
    assert!(apex.get_cert().is_some());
    let wildcard = manager.get_cert_by_host("sub.example.com").unwrap();
    assert!(wildcard.get_cert().is_none());
    let statuses = manager.cert_statuses();
    assert_eq!(
        statuses
            .iter()
            .find(|status| status.host == "*.example.com")
            .unwrap()
            .state,
        AcmeCertState::Ordering
    );
}

#[tokio::test]
async fn two_hosts_share_a_challenge_name_without_overwriting() {
    const NAME: &str = "_acme-challenge.example.com";
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    dns.propagates.store(true, Ordering::SeqCst);
    let manager = dns_manager(temp.path(), &server, "test-shared-name", &dns).await;

    wait_until(|| server.validations_waiting() == 2).await;
    let values = dns.values(NAME);
    assert_eq!(values.len(), 2);
    assert_ne!(values[0], values[1]);

    // The first to finish takes only its own value away.
    server.validation_gate.add_permits(1);
    wait_until(|| dns.values(NAME).len() == 1).await;
    assert!(values.contains(&dns.values(NAME)[0]));
    server.validation_gate.add_permits(1);
    wait_until(|| dns.values(NAME).is_empty()).await;
    for domain in ["example.com", "*.example.com"] {
        let stub = manager.get_cert_by_host(domain).unwrap();
        wait_until(|| stub.status().state == AcmeCertState::Ready).await;
        assert_eq!(
            stub.status().installed.unwrap().dns_names,
            vec![domain.to_string()]
        );
    }
    assert_eq!(server.orders(), 2);
}

#[tokio::test]
async fn propagation_timeout_fails_the_order_and_removes_the_challenge() {
    let temp = tempfile::tempdir().unwrap();
    let server = MockAcme::new().await;
    let dns = Arc::new(FakeDns::default());
    let manager = dns_manager(temp.path(), &server, "test-timeout", &dns).await;

    wait_until(|| {
        manager
            .cert_statuses()
            .iter()
            .all(|status| status.last_error.is_some())
    })
    .await;
    for status in manager.cert_statuses() {
        assert_eq!(status.state, AcmeCertState::Ordering);
        assert!(
            status
                .last_error
                .as_ref()
                .unwrap()
                .message
                .contains("_acme-challenge.example.com is not visible in time")
        );
        assert!(status.next_retry_at.unwrap() > status.last_error.unwrap().at);
    }
    wait_until(|| dns.values("_acme-challenge.example.com").is_empty()).await;
    assert_eq!(server.validations_waiting(), 0, "the CA was never asked");
}

/// Keeps the TXT values of pebble's challenge test server, which can only set or
/// clear a whole name.
struct ChallengeServerDns {
    url: String,
    records: tokio::sync::Mutex<HashMap<String, Vec<String>>>,
    most_values: std::sync::atomic::AtomicUsize,
}

impl ChallengeServerDns {
    async fn change(&self, op: &str, name: &str, value: &str) -> Result<()> {
        let client = reqwest::Client::new();
        let mut records = self.records.lock().await;
        let values = records.entry(name.to_string()).or_default();
        match op {
            "add_challenge" => values.push(value.to_string()),
            _ => values.retain(|known| known != value),
        }
        self.most_values.fetch_max(values.len(), Ordering::SeqCst);
        let host = format!("{name}.");
        client
            .post(format!("{}/clear-txt", self.url))
            .json(&serde_json::json!({ "host": host }))
            .send()
            .await?
            .error_for_status()?;
        for value in values {
            client
                .post(format!("{}/set-txt", self.url))
                .json(&serde_json::json!({ "host": host, "value": value }))
                .send()
                .await?
                .error_for_status()?;
        }
        Ok(())
    }
}

struct ChallengeServerFactory(Arc<ChallengeServerDns>);

#[async_trait::async_trait]
impl DnsProviderFactory for ChallengeServerFactory {
    async fn create(
        &self,
        _acme_mgr: Weak<AcmeCertManager>,
        _params: serde_json::Value,
    ) -> Result<DnsProviderRef> {
        let dns = self.0.clone();
        Ok(Arc::new(
            move |op: String, domain: String, value: String| {
                let dns = dns.clone();
                async move { dns.change(&op, &domain, &value).await }
            },
        ))
    }

    // Both orders have written their challenge before either is checked.
    async fn wait_propagation(&self, domain: &str, _key_hash: &str) -> Result<()> {
        for _ in 0..500 {
            if self.0.most_values.load(Ordering::SeqCst) == 2 {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Err(anyhow::anyhow!("{domain} has one value only"))
    }
}

/// Against a real ACME server:
/// `pebble-challtestsrv -doh "" -http01 "" -https01 "" -tlsalpn01 "" -dnsserver :8053`,
/// `pebble -config … -dnsserver 127.0.0.1:8053`, then
/// `SSL_CERT_FILE=<ca of pebble> PEBBLE_DIRECTORY=https://localhost:14000/dir
/// PEBBLE_CHALLTESTSRV=http://127.0.0.1:8055 cargo test -p cyfs-acme pebble -- --ignored`.
#[tokio::test]
#[ignore]
async fn pebble_issues_two_hosts_with_one_challenge_name() {
    const PROVIDER: &str = "test-pebble";
    let temp = tempfile::tempdir().unwrap();
    let dns = Arc::new(ChallengeServerDns {
        url: std::env::var("PEBBLE_CHALLTESTSRV").unwrap(),
        records: Default::default(),
        most_values: Default::default(),
    });
    AcmeCertManager::register_dns_provider_factory(
        PROVIDER,
        Arc::new(ChallengeServerFactory(dns.clone())),
    );
    let manager = AcmeCertManager::create(CertManagerConfig {
        account: Some("test@example.org".to_string()),
        acme_server: std::env::var("PEBBLE_DIRECTORY").unwrap(),
        keystore_path: temp.path().join("acme").to_string_lossy().into_owned(),
        dns_providers: Some(HashMap::from([(
            PROVIDER.to_string(),
            serde_json::json!({}),
        )])),
        identity_manager: Some(AcmeIdentityConfig {
            public_root_path: Some(temp.path().join("identity").to_string_lossy().into_owned()),
            security_root_path: Some(
                temp.path().join("security").to_string_lossy().into_owned(),
            ),
        }),
        ..CertManagerConfig::default()
    })
    .await
    .unwrap();
    let domains = ["home.pebble-test.org", "*.home.pebble-test.org"];
    for domain in domains {
        manager
            .add_acme_item(AcmeItem::new(
                domain.to_string(),
                ChallengeType::Dns01,
                Some(serde_json::json!({ "dns_provider": PROVIDER })),
            ))
            .unwrap();
    }
    for _ in 0..600 {
        let statuses = manager.cert_statuses();
        if let Some(error) = statuses.iter().find_map(|s| s.last_error.clone()) {
            panic!("{}", error.message);
        }
        if statuses.iter().all(|s| s.state == AcmeCertState::Ready) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for domain in domains {
        let status = manager.get_cert_by_host(domain).unwrap().status();
        assert_eq!(status.state, AcmeCertState::Ready, "{status:?}");
        assert_eq!(
            status.installed.unwrap().dns_names,
            vec![domain.to_string()]
        );
    }
    for _ in 0..100 {
        if dns.records.lock().await.values().all(Vec::is_empty) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("challenges left behind");
}

fn generate_test_cert(domain: &str, valid_days: u32) -> (Vec<u8>, Vec<u8>) {
    let now = chrono::Utc::now();
    generate_test_cert_between(domain, now, now + chrono::Duration::days(valid_days.into()))
}

fn generate_test_cert_between(
    domain: &str,
    not_before: chrono::DateTime<chrono::Utc>,
    not_after: chrono::DateTime<chrono::Utc>,
) -> (Vec<u8>, Vec<u8>) {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();

    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", domain).unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();

    let not_before = Asn1Time::from_unix(not_before.timestamp()).unwrap();
    let not_after = Asn1Time::from_unix(not_after.timestamp()).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();

    let san = SubjectAlternativeName::new()
        .dns(domain)
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(san).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();

    let cert = builder.build().to_pem().unwrap();
    let key = pkey.private_key_to_pem_pkcs8().unwrap();
    (cert, key)
}

#[path = "eab_tests.rs"]
mod eab_tests;
