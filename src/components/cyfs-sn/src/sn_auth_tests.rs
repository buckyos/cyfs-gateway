use super::*;

async fn new_test_db() -> SnResult<(tempfile::TempDir, SqliteSnAuthDB)> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let db_path = tmp_dir.path().join("sn_auth.sqlite3");
    let db = SqliteSnAuthDB::new_by_path(db_path.to_string_lossy().as_ref()).await?;
    db.initialize_database().await?;
    Ok((tmp_dir, db))
}

async fn assign_test_relay(db: &SqliteSnAuthDB, zone: &str) -> SnResult<RelayAssignment> {
    if db.get_relay_node("relay-a").await?.is_none() {
        db.register_relay_node(RelayNodeRegistration {
            relay_id: "relay-a".to_string(),
            relay_sn: "relay-a.example".to_string(),
            ips: [
                "192.0.2.10".parse().unwrap(),
                "2001:db8::10".parse().unwrap(),
            ],
            public_host: "relay-a.example".to_string(),
            http_endpoint: None,
            rtcp_endpoint: None,
            region: Some("test".to_string()),
            isp: None,
            tags: Vec::new(),
            capabilities: vec!["rtcp_relay".to_string()],
            status: None,
            capacity_score: Some(100),
        })
        .await?;
    }
    db.assign_zone_relay(AssignZoneRelayReq {
        zone: zone.to_string(),
        relay_id: Some("relay-a".to_string()),
        relay_sn: None,
        from_ip: None,
        region: None,
        source: crate::RelayAssignmentSource::Admin,
        reason: Some("test".to_string()),
        sticky_until: None,
        lease_expires_at: None,
        backup_relay_id: None,
        source_version: Some("v2".to_string()),
    })
    .await
}

#[test]
fn test_canonical_email_validation() {
    assert_eq!(
        canonical_email("  Alice.Recovery+SN@Example.COM  ").unwrap(),
        "alice.recovery+sn@example.com"
    );
    for invalid in [
        "",
        "missing-at.example.com",
        "two@@example.com",
        ".alice@example.com",
        "alice..sn@example.com",
        "alice@-example.com",
        "alice@example..com",
        "爱丽丝@example.com",
    ] {
        assert!(canonical_email(invalid).is_err(), "must reject {invalid:?}");
    }
}

#[tokio::test]
async fn test_register_email_is_normalized_queryable_and_unique() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("email-code-1").await?;
    db.insert_activation_code("email-code-2").await?;

    assert!(
        db.register_user(
            "email-code-1",
            "alice",
            "  Alice.Recovery@Example.COM  ",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );
    let by_name = db.get_user_info("alice").await?.unwrap();
    assert_eq!(by_name.email.as_deref(), Some("alice.recovery@example.com"));
    let by_email = db
        .get_user_by_email("ALICE.RECOVERY@EXAMPLE.COM")
        .await?
        .unwrap();
    assert_eq!(by_email.username.as_deref(), Some("alice"));

    let duplicate = db
        .register_user(
            "email-code-2",
            "bob",
            "alice.recovery@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await
        .unwrap_err();
    assert_eq!(duplicate.code(), SnErrorCode::EmailAlreadyBound);
    assert!(duplicate.msg().contains("alice.recovery@example.com"));
    assert!(db.check_active_code("email-code-2").await?);
    assert!(!db.is_user_exist("bob").await?);

    // 应用层预查之外，SQLite 唯一索引也必须独立拒绝重复绑定。
    let raw_duplicate =
        sqlx::query("INSERT INTO users (username, email, state) VALUES (?1, ?2, 'active')")
            .bind("raw-duplicate")
            .bind("alice.recovery@example.com")
            .execute(&db.pool)
            .await
            .unwrap_err();
    assert!(raw_duplicate
        .as_database_error()
        .is_some_and(|error| error.is_unique_violation()));

    Ok(())
}

#[tokio::test]
async fn test_concurrent_registration_rejects_same_normalized_email() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("email-race-code-1").await?;
    db.insert_activation_code("email-race-code-2").await?;
    let db = Arc::new(db);

    let alice = {
        let db = db.clone();
        tokio::spawn(async move {
            db.register_user(
                "email-race-code-1",
                "alice",
                "Recovery@Example.COM",
                "hash",
                "salt",
                "pbkdf2",
            )
            .await
        })
    };
    let bob = {
        let db = db.clone();
        tokio::spawn(async move {
            db.register_user(
                "email-race-code-2",
                "bob",
                " recovery@example.com ",
                "hash",
                "salt",
                "pbkdf2",
            )
            .await
        })
    };

    let outcomes = [
        alice.await.expect("alice registration task panicked"),
        bob.await.expect("bob registration task panicked"),
    ];
    let mut successes = 0;
    let mut conflicts = 0;
    for outcome in outcomes {
        match outcome {
            Ok(true) => successes += 1,
            Err(error) if error.code() == SnErrorCode::EmailAlreadyBound => conflicts += 1,
            other => panic!("unexpected concurrent registration outcome: {other:?}"),
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(conflicts, 1);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE email = ?1")
            .bind("recovery@example.com")
            .fetch_one(&db.pool)
            .await
            .map_err(|e| SqliteSnAuthDB::db_err("count registered email failed", e))?,
        1
    );

    Ok(())
}

#[tokio::test]
async fn test_unversioned_legacy_schema_is_rejected() -> SnResult<()> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let db_path = tmp_dir.path().join("legacy-sn-auth.sqlite3");
    let db = SqliteSnAuthDB::new_by_path(db_path.to_string_lossy().as_ref()).await?;
    sqlx::query(
        "CREATE TABLE users (
                username TEXT PRIMARY KEY,
                state TEXT NOT NULL DEFAULT 'active',
                public_key TEXT NOT NULL DEFAULT '',
                activation_code TEXT,
                zone_config TEXT NOT NULL DEFAULT '',
                self_cert INTEGER NOT NULL DEFAULT 0,
                user_domain TEXT,
                sn_ips TEXT
            )",
    )
    .execute(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("create legacy users table failed", e))?;
    let error = db.initialize_database().await.unwrap_err();
    assert!(error
        .to_string()
        .contains("incompatible schema, recreate database"));

    Ok(())
}

#[tokio::test]
async fn test_activation_code_and_auth_flow() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    let codes = db.generate_activation_codes(3).await?;
    assert_eq!(codes.len(), 3);
    assert!(codes.iter().all(|code| code.len() == ACTIVATION_CODE_LEN));

    let active_code = codes[0].as_str();
    assert!(db.check_active_code(active_code).await?);
    assert!(
        db.register_user(
            active_code,
            "alice",
            "alice@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );
    assert!(!db.check_active_code(active_code).await?);
    assert!(
        !db.register_user(
            active_code,
            "bob",
            "bob@example.com",
            "hash2",
            "salt2",
            "pbkdf2",
        )
        .await?
    );
    assert!(db.is_user_exist("alice").await?);

    let user = db.get_user_info("alice").await?.unwrap();
    assert_eq!(user.username.as_deref(), Some("alice"));
    assert_eq!(user.email.as_deref(), Some("alice@example.com"));
    assert_eq!(user.activation_code.as_deref(), Some(active_code));
    assert_eq!(user.public_key, "");
    assert!(!user.self_cert);

    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(auth.username, "alice");
    assert_eq!(auth.password_hash, "hash");
    assert_eq!(auth.password_salt, "salt");
    assert_eq!(auth.password_algo, "pbkdf2");
    assert!(auth.last_login_at.is_none());

    db.update_last_login("alice", 12345).await?;
    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(auth.last_login_at, Some(12345));
    assert_eq!(auth.updated_at, 12345);

    db.update_password_credential("alice", "hash-2", "salt-2", "pbkdf2")
        .await?;
    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(auth.password_hash, "hash-2");
    assert_eq!(auth.password_salt, "salt-2");
    assert_eq!(auth.password_algo, "pbkdf2");
    assert_eq!(auth.last_login_at, Some(12345));
    assert!(auth.updated_at > 12345);
    let missing = db
        .update_password_credential("nobody", "hash", "salt", "pbkdf2")
        .await
        .unwrap_err();
    assert_eq!(missing.code(), SnErrorCode::UserNotFound);

    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.username, "alice");
    assert_eq!(zone.bns_name, "alice");
    assert!(!zone.self_cert);

    Ok(())
}

#[tokio::test]
async fn test_register_with_relay_reports_pending_then_provider_compensates() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("relay-register-code").await?;
    let result = db
        .register_user_with_relay_allocation(RegisterUserWithRelayAllocationReq {
            active_code: "relay-register-code".to_string(),
            username: "alice".to_string(),
            owner_did: Some("did:bns:alice".to_string()),
            email: "alice@example.com".to_string(),
            password_hash: "hash".to_string(),
            password_salt: "salt".to_string(),
            password_algo: "pbkdf2".to_string(),
            preferred_region: Some("test".to_string()),
            source_ip: Some("192.0.2.1".parse().unwrap()),
            source_version: Some("v1".to_string()),
        })
        .await?;
    assert!(result.registered);
    assert!(matches!(
        result.relay,
        Some(RegistrationRelayAllocation::Pending {
            error_code: SnErrorCode::NotFound,
            ..
        })
    ));
    assert!(db.get_user_info("alice").await?.unwrap().relay.is_none());

    db.register_relay_node(RelayNodeRegistration {
        relay_id: "relay-a".to_string(),
        relay_sn: "relay-a.example".to_string(),
        ips: [
            "192.0.2.50".parse().unwrap(),
            "2001:db8::50".parse().unwrap(),
        ],
        public_host: "relay-a.example".to_string(),
        http_endpoint: None,
        rtcp_endpoint: None,
        region: Some("test".to_string()),
        isp: None,
        tags: Vec::new(),
        capabilities: Vec::new(),
        status: None,
        capacity_score: Some(100),
    })
    .await?;
    let user = db.get_user_info("alice").await?.unwrap();
    assert_eq!(
        user.relay.as_ref().map(|relay| relay.relay_id.as_str()),
        Some("relay-a")
    );
    assert_eq!(
        db.get_zone_info("alice").await?.unwrap().relay.unwrap(),
        user.relay.unwrap()
    );
    Ok(())
}

#[tokio::test]
async fn test_register_with_relay_rolls_back_user_when_pending_cannot_commit() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("relay-atomic-code").await?;
    sqlx::query("DROP TABLE relay_allocation_pending")
        .execute(&db.pool)
        .await
        .unwrap();

    let error = db
        .register_user_with_relay_allocation(RegisterUserWithRelayAllocationReq {
            active_code: "relay-atomic-code".to_string(),
            username: "alice".to_string(),
            owner_did: None,
            email: "alice@example.com".to_string(),
            password_hash: "hash".to_string(),
            password_salt: "salt".to_string(),
            password_algo: "pbkdf2".to_string(),
            preferred_region: None,
            source_ip: None,
            source_version: None,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), SnErrorCode::DBError);
    assert!(!db.is_user_exist("alice").await?);
    assert!(db.check_active_code("relay-atomic-code").await?);
    Ok(())
}

#[tokio::test]
async fn test_activate_binding_flow_and_supersede() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("alice-code").await?;
    db.insert_activation_code("bob-code").await?;
    assert!(
        db.register_user(
            "alice-code",
            "alice",
            "alice@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );
    assert!(
        db.register_user(
            "bob-code",
            "bob",
            "bob@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );

    let binding = db
        .activate_user_domain_binding("alice", "*.Example.COM.", "PKX(alice-owner-key)")
        .await?;
    assert_eq!(binding.domain, "example.com");
    assert_eq!(binding.pkx_record_name, "_pkx.example.com");
    assert_eq!(binding.pkx, "PKX(alice-owner-key)");
    assert_eq!(
        db.get_user_by_domain("api.example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        db.get_user_info("alice")
            .await?
            .unwrap()
            .user_domain
            .as_deref(),
        Some("example.com")
    );

    // 域名转让：bob 完成自己的 DNS proof（由服务端校验后调用），无需
    // alice 先手工 unbind；旧 active binding 被 supersede、旧缓存清空。
    let takeover = db
        .activate_user_domain_binding("bob", "example.com", "PKX(bob-owner-key)")
        .await?;
    assert_eq!(takeover.domain, "example.com");
    assert_eq!(
        db.get_user_by_domain("api.example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("bob")
    );
    assert_eq!(
        binding_state(&db, "example.com", "alice").await?,
        DOMAIN_BINDING_SUPERSEDED
    );
    assert!(db
        .get_user_info("alice")
        .await?
        .unwrap()
        .user_domain
        .is_none());

    db.unbind_user_domain("bob", "example.com").await?;
    assert!(db.get_user_by_domain("api.example.com").await?.is_none());
    // unbind 只影响 bob 的 active 行，alice 的 superseded 审计态保持不变。
    assert_eq!(
        binding_state(&db, "example.com", "alice").await?,
        DOMAIN_BINDING_SUPERSEDED
    );

    Ok(())
}

#[tokio::test]
async fn test_zone_info_patch_and_session_revocation() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("zone-code").await?;
    assert!(
        db.register_user(
            "zone-code",
            "alice",
            "alice@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );

    db.update_zone_info(
        "alice",
        ZoneInfoPatch {
            zone: Some("did:zone:alice".to_string()),
            self_cert: Some(true),
            cert_checked_at: Some(10),
            cert_expires_at: Some(20),
            sn_ips: Some("[\"1.2.3.4\"]".to_string()),
            source_version: Some("v1".to_string()),
            ..Default::default()
        },
    )
    .await?;
    assign_test_relay(&db, "alice").await?;
    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.zone.as_deref(), Some("did:zone:alice"));
    assert_eq!(zone.relay_sn.as_deref(), Some("relay-a.example"));
    assert!(zone.self_cert);
    assert_eq!(zone.sn_ips.as_deref(), Some("[\"1.2.3.4\"]"));
    assert_eq!(db.get_user_info("alice").await?.unwrap().self_cert, true);

    db.create_account_session("refresh-1", "alice", "sn-refresh", 1, 100)
        .await?;
    let session = db.get_account_session("refresh-1").await?.unwrap();
    assert_eq!(session.state, SESSION_ACTIVE);
    db.revoke_account_session("refresh-1", 50).await?;
    let session = db.get_account_session("refresh-1").await?.unwrap();
    assert_eq!(session.state, SESSION_REVOKED);
    assert_eq!(session.revoked_at, Some(50));

    db.create_account_session("refresh-2", "alice", "sn-refresh", 51, 100)
        .await?;
    assert_eq!(db.revoke_user_sessions("alice", 60).await?, 1);
    let session = db.get_account_session("refresh-2").await?.unwrap();
    assert_eq!(session.state, SESSION_REVOKED);

    Ok(())
}

#[tokio::test]
async fn test_clear_state_by_active_code_resets_account_and_emits_dns_changes() -> SnResult<()>
{
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("clear-me").await?;
    assert!(
        db.register_user(
            "clear-me",
            "alice",
            "alice@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );

    db.put_user_dns_value(
        "alice",
        "alice.example.com",
        UserDnsRecordType::A,
        "127.0.0.1",
        60,
    )
    .await?;

    let result = db.clear_state_by_active_code("clear-me").await?;
    assert_eq!(result.deleted_users, 1);
    assert!(result.activation_code_reset);
    assert!(db.check_active_code("clear-me").await?);
    assert!(!db.is_user_exist("alice").await?);
    assert!(db.get_auth("alice").await?.is_none());
    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.username, "alice");
    assert_eq!(zone.bns_name, "alice");
    assert!(!zone.self_cert);
    assert!(zone.zone.is_none());
    let changes = db.list_user_dns_changes(0, 10).await?;
    assert_eq!(changes.changes.len(), 2);
    assert_eq!(
        changes.changes.last().unwrap().operation,
        UserDnsChangeOperation::DeleteName
    );

    Ok(())
}

#[tokio::test]
async fn test_fresh_user_dns_schema_has_constraints_and_no_compatibility_tables() -> SnResult<()>
{
    let (_tmp_dir, db) = new_test_db().await?;
    let foreign_keys = sqlx::query_scalar::<_, i64>("PRAGMA foreign_keys")
        .fetch_one(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("read foreign_keys pragma failed", e))?;
    assert_eq!(foreign_keys, 1);

    let tables = sqlx::query_scalar::<_, String>(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    )
    .fetch_all(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("list schema tables failed", e))?;
    for expected in [
        "user_dns_names",
        "user_dns_rrsets",
        "user_dns_rdata",
        "user_dns_state",
        "user_dns_changes",
    ] {
        assert!(tables.iter().any(|table| table == expected));
    }
    for removed in ["devices", "did_documents", "user_dns_records"] {
        assert!(!tables.iter().any(|table| table == removed));
    }

    let rrset_columns = sqlx::query("PRAGMA table_info(user_dns_rrsets)")
        .fetch_all(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("read RRset columns failed", e))?;
    assert_eq!(
        rrset_columns
            .iter()
            .find(|row| row.get::<String, _>("name") == "name")
            .unwrap()
            .get::<i64, _>("pk"),
        1
    );
    assert_eq!(
        rrset_columns
            .iter()
            .find(|row| row.get::<String, _>("name") == "record_type")
            .unwrap()
            .get::<i64, _>("pk"),
        2
    );
    let rdata_foreign_keys = sqlx::query("PRAGMA foreign_key_list(user_dns_rdata)")
        .fetch_all(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("read rdata foreign keys failed", e))?;
    assert_eq!(rdata_foreign_keys.len(), 2);
    assert!(rdata_foreign_keys
        .iter()
        .all(|row| row.get::<String, _>("on_delete") == "CASCADE"));
    let name_indexes = sqlx::query("PRAGMA index_list(user_dns_names)")
        .fetch_all(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("read user DNS indexes failed", e))?;
    assert!(name_indexes
        .iter()
        .any(|row| { row.get::<String, _>("name") == "idx_user_dns_names_owner_name" }));
    let rrset_sql = sqlx::query_scalar::<_, String>(
        "SELECT sql FROM sqlite_master
             WHERE type = 'table' AND name = 'user_dns_rrsets'",
    )
    .fetch_one(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("read RRset DDL failed", e))?;
    assert!(rrset_sql.contains("record_type IN ('A', 'AAAA', 'TXT')"));
    assert!(rrset_sql.contains("ttl BETWEEN 30 AND 86400"));
    Ok(())
}

#[tokio::test]
async fn test_user_dns_canonicalization_owner_claim_and_stable_values() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    for (code, username) in [("dns-alice", "alice"), ("dns-bob", "bob")] {
        db.insert_activation_code(code).await?;
        assert!(
            db.register_user(
                code,
                username,
                format!("{}@example.com", username).as_str(),
                "h",
                "s",
                "pbkdf2",
            )
            .await?
        );
    }
    let a = db
        .put_user_dns_value(
            "alice",
            "Host.Example.COM.",
            UserDnsRecordType::A,
            "192.000.002.001",
            600,
        )
        .await;
    assert!(a.is_err(), "non-canonical IPv4 syntax must be rejected");
    db.put_user_dns_value(
        "alice",
        "Host.Example.COM.",
        UserDnsRecordType::A,
        "192.0.2.1",
        600,
    )
    .await?;
    db.put_user_dns_value(
        "alice",
        "host.example.com",
        UserDnsRecordType::Aaaa,
        "2001:0db8:0:0:0:0:0:1",
        300,
    )
    .await?;
    for value in ["z,value", "a,value"] {
        db.put_user_dns_value(
            "alice",
            "host.example.com",
            UserDnsRecordType::Txt,
            value,
            120,
        )
        .await?;
    }
    let rrsets = db.list_user_dns_rrsets("alice").await?;
    assert_eq!(
        rrsets
            .iter()
            .find(|rrset| rrset.record_type == UserDnsRecordType::Aaaa)
            .unwrap()
            .values,
        vec!["2001:db8::1"]
    );
    assert_eq!(
        rrsets
            .iter()
            .find(|rrset| rrset.record_type == UserDnsRecordType::Txt)
            .unwrap()
            .values,
        vec!["a,value", "z,value"]
    );
    let conflict = db
        .put_user_dns_value(
            "bob",
            "host.example.com",
            UserDnsRecordType::Txt,
            "mine",
            600,
        )
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), SnErrorCode::Conflict);
    Ok(())
}

#[tokio::test]
async fn test_concurrent_user_dns_claim_and_multivalue_add() -> SnResult<()> {
    let (tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("claim-a").await?;
    db.insert_activation_code("claim-b").await?;
    assert!(
        db.register_user("claim-a", "alice", "alice@example.com", "h", "s", "pbkdf2",)
            .await?
    );
    assert!(
        db.register_user("claim-b", "bob", "bob@example.com", "h", "s", "pbkdf2",)
            .await?
    );
    let db = Arc::new(db);
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut claims = Vec::new();
    for owner in ["alice", "bob"] {
        let db = db.clone();
        let barrier = barrier.clone();
        claims.push(tokio::spawn(async move {
            barrier.wait().await;
            db.put_user_dns_value(
                owner,
                "claimed.example.com",
                UserDnsRecordType::Txt,
                owner,
                600,
            )
            .await
        }));
    }
    barrier.wait().await;
    let outcomes = [
        claims.remove(0).await.unwrap(),
        claims.remove(0).await.unwrap(),
    ];
    assert_eq!(outcomes.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| result
                .as_ref()
                .err()
                .is_some_and(|error| error.code() == SnErrorCode::Conflict))
            .count(),
        1
    );

    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut adds = Vec::new();
    for value in ["one", "two"] {
        let db = db.clone();
        let barrier = barrier.clone();
        adds.push(tokio::spawn(async move {
            barrier.wait().await;
            db.put_user_dns_value(
                "alice",
                "multi.example.com",
                UserDnsRecordType::Txt,
                value,
                600,
            )
            .await
        }));
    }
    barrier.wait().await;
    for add in adds {
        add.await.unwrap()?;
    }
    assert_eq!(
        db.get_user_dns_rrset("multi.example.com", UserDnsRecordType::Txt)
            .await?
            .rrset
            .unwrap()
            .values,
        vec!["one", "two"]
    );

    db.put_user_dns_value(
        "alice",
        "interleave.example.com",
        UserDnsRecordType::Txt,
        "remove-me",
        600,
    )
    .await?;
    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let add = {
        let db = db.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            db.put_user_dns_value(
                "alice",
                "interleave.example.com",
                UserDnsRecordType::Txt,
                "keep-me",
                600,
            )
            .await
        })
    };
    let remove = {
        let db = db.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            db.remove_user_dns_value(
                "alice",
                "interleave.example.com",
                UserDnsRecordType::Txt,
                "remove-me",
            )
            .await
        })
    };
    barrier.wait().await;
    assert!(add.await.unwrap()?.changed);
    assert!(remove.await.unwrap()?.changed);
    assert_eq!(
        db.get_user_dns_rrset("interleave.example.com", UserDnsRecordType::Txt)
            .await?
            .rrset
            .unwrap()
            .values,
        vec!["keep-me"]
    );

    let barrier = Arc::new(tokio::sync::Barrier::new(3));
    let mut duplicates = Vec::new();
    for _ in 0..2 {
        let db = db.clone();
        let barrier = barrier.clone();
        duplicates.push(tokio::spawn(async move {
            barrier.wait().await;
            db.put_user_dns_value(
                "alice",
                "duplicate.example.com",
                UserDnsRecordType::Txt,
                "same-request",
                600,
            )
            .await
        }));
    }
    barrier.wait().await;
    let duplicate_results = [
        duplicates.remove(0).await.unwrap()?,
        duplicates.remove(0).await.unwrap()?,
    ];
    assert_eq!(
        duplicate_results
            .iter()
            .filter(|result| result.changed)
            .count(),
        1
    );
    drop(tmp_dir);
    Ok(())
}

#[tokio::test]
async fn test_resolver_recovers_from_user_dns_change_retention_gap() -> SnResult<()> {
    use crate::{SnAuthResolverReader, SnResolver, SnResolverConfig};
    use name_client::RecordType;

    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("gap-code").await?;
    assert!(
        db.register_user("gap-code", "alice", "alice@example.com", "h", "s", "pbkdf2",)
            .await?
    );
    let name = "host.alice.web3.example";
    let initial = db
        .put_user_dns_value("alice", name, UserDnsRecordType::A, "192.0.2.1", 600)
        .await?;
    let db = Arc::new(db);
    let auth: SnAuthDBRef = db.clone();
    let resolver = SnResolver::new(
        SnResolverConfig::new(
            "example",
            Some("192.0.2.10".parse().unwrap()),
            None,
            None,
            Vec::new(),
        ),
        Arc::new(SnAuthResolverReader::new(auth.clone())),
    );
    assert_eq!(
        resolver
            .resolve_dns_cached(name, RecordType::A)
            .await
            .unwrap()
            .addresses,
        vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
    );
    let added = auth
        .put_user_dns_value("alice", name, UserDnsRecordType::A, "192.0.2.2", 600)
        .await?;
    let removed = auth
        .remove_user_dns_value("alice", name, UserDnsRecordType::A, "192.0.2.1")
        .await?;
    assert!(initial.changed && added.changed && removed.changed);
    assert!(initial.revision < added.revision && added.revision < removed.revision);
    assert_eq!(
        removed.rrset.as_ref().unwrap().values,
        vec!["192.0.2.2".to_string()]
    );
    assert_eq!(
        auth.get_user_dns_rrset(name, UserDnsRecordType::A)
            .await?
            .rrset
            .unwrap()
            .values,
        vec!["192.0.2.2".to_string()]
    );
    // Delete the first change after the resolver's cursor, regardless of
    // revisions consumed by account setup. The remaining change must now
    // be separated by a real gap and force a cache reset.
    sqlx::query("DELETE FROM user_dns_changes WHERE revision <= ?1")
        .bind(added.revision as i64)
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("simulate DNS retention gap failed", e))?;
    let page = auth.list_user_dns_changes(initial.revision, 10).await?;
    assert_eq!(page.earliest_available_revision, removed.revision);
    assert_eq!(
        resolver.synchronize_user_dns_changes().await.unwrap(),
        removed.revision
    );
    assert_eq!(
        resolver
            .resolve_dns_cached(name, RecordType::A)
            .await
            .unwrap()
            .addresses,
        vec!["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]
    );
    Ok(())
}

// ---- §3.1 账号与凭证（DB 层）----

/// 激活码：生成 32 位、charset 受限、唯一；`check_active_code` 区分存在/已用/未知；
/// 注册后事务内置 `used=1`，二次使用被拒。
#[tokio::test]
async fn test_activation_code_generation_and_single_use() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;

    let codes = db.generate_activation_codes(8).await?;
    assert_eq!(codes.len(), 8);
    for code in &codes {
        assert_eq!(code.len(), ACTIVATION_CODE_LEN);
        assert!(code.bytes().all(|b| ACTIVATION_CODE_CHARS.contains(&b)));
    }
    let unique: std::collections::HashSet<_> = codes.iter().cloned().collect();
    assert_eq!(unique.len(), codes.len(), "generated codes must be unique");

    // 未知激活码 → false（既非存在也非未用）。
    assert!(!db.check_active_code("does-not-exist").await?);

    let code = codes[0].as_str();
    assert!(db.check_active_code(code).await?);
    assert!(
        db.register_user(code, "alice", "alice@example.com", "h", "s", "pbkdf2")
            .await?
    );

    // 注册后事务内 used=1。
    let used: i64 = sqlx::query_scalar("SELECT used FROM activation_codes WHERE code = ?1")
        .bind(code)
        .fetch_one(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("read used flag failed", e))?;
    assert_eq!(used, 1);
    assert!(!db.check_active_code(code).await?);

    // 二次使用被拒（既不创建用户，也不报错，按契约返回 false）。
    assert!(
        !db.register_user(code, "bob", "bob@example.com", "h", "s", "pbkdf2")
            .await?
    );
    assert!(!db.is_user_exist("bob").await?);

    Ok(())
}

/// `register_user` 事务性：`users` + `user_auth` + `zone_info` 一致写入，激活码标记 used。
#[tokio::test]
async fn test_register_user_writes_consistent_rows() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("code-1").await?;
    assert!(
        db.register_user(
            "code-1",
            "alice",
            "alice@example.com",
            "hash",
            "salt",
            "pbkdf2",
        )
        .await?
    );

    // users 行。
    let user = db.get_user_info("alice").await?.unwrap();
    assert_eq!(user.username.as_deref(), Some("alice"));
    assert_eq!(user.activation_code.as_deref(), Some("code-1"));
    assert!(matches!(user.state, UserState::Active));

    // user_auth 行。
    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(auth.username, "alice");
    assert_eq!(auth.password_hash, "hash");
    assert_eq!(auth.password_salt, "salt");
    assert_eq!(auth.password_algo, "pbkdf2");

    // zone_info 行（bns_name 默认为 username）。
    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.username, "alice");
    assert_eq!(zone.bns_name, "alice");

    // 同名二次注册（换激活码）被拒，且不破坏已有行。
    db.insert_activation_code("code-2").await?;
    assert!(
        !db.register_user(
            "code-2",
            "alice",
            "alice2@example.com",
            "h2",
            "s2",
            "pbkdf2",
        )
        .await?
    );
    // code-2 未被消费。
    assert!(db.check_active_code("code-2").await?);
    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(
        auth.password_hash, "hash",
        "existing auth must be untouched"
    );

    Ok(())
}

/// 命名锁下并发注册：N 个任务用同一激活码注册不同用户名，只允许一个成功。
#[tokio::test]
async fn test_register_user_concurrent_single_success() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("shared-code").await?;
    let db = Arc::new(db);

    let mut handles = Vec::new();
    for i in 0..8 {
        let db = db.clone();
        handles.push(tokio::spawn(async move {
            db.register_user(
                "shared-code",
                &format!("user-{i}"),
                &format!("user-{i}@example.com"),
                "hash",
                "salt",
                "pbkdf2",
            )
            .await
        }));
    }

    let mut success = 0;
    for handle in handles {
        if handle.await.expect("task panicked")? {
            success += 1;
        }
    }
    assert_eq!(success, 1, "exactly one concurrent registration may win");

    // 激活码已消费，且只创建了一个用户。
    assert!(!db.check_active_code("shared-code").await?);
    let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("count users failed", e))?;
    assert_eq!(user_count, 1);

    Ok(())
}

/// 密码：PBKDF2-sha256-100000、16B salt(hex)、32B hash(hex)；`verify_password` 正确/错误；
/// 服务端不存明文；不支持的算法被拒。
#[tokio::test]
async fn test_password_pbkdf2_hash_and_verify() -> SnResult<()> {
    use crate::sn_auth_manager::{hash_password, verify_password, PASSWORD_ALGO};

    let (hash, salt) = hash_password("hunter2")
        .map_err(|e| sn_err!(SnErrorCode::Failed, "hash failed: {:?}", e))?;
    // 16 字节 salt → 32 hex 字符；32 字节 hash → 64 hex 字符。
    assert_eq!(salt.len(), 32);
    assert_eq!(hash.len(), 64);
    assert_eq!(hex::decode(&salt).unwrap().len(), 16);
    assert_eq!(hex::decode(&hash).unwrap().len(), 32);
    // 不存明文。
    assert_ne!(hash, "hunter2");

    // 同一密码 + 不同随机 salt → 不同 hash。
    let (hash2, salt2) = hash_password("hunter2")
        .map_err(|e| sn_err!(SnErrorCode::Failed, "hash failed: {:?}", e))?;
    assert_ne!(salt, salt2);
    assert_ne!(hash, hash2);

    let auth = SnAuthInfo {
        username: "alice".to_string(),
        password_hash: hash,
        password_salt: salt,
        password_algo: PASSWORD_ALGO.to_string(),
        created_at: 0,
        updated_at: 0,
        last_login_at: None,
    };
    assert!(verify_password("hunter2", &auth).map_err(|e| sn_err!(
        SnErrorCode::Failed,
        "verify failed: {:?}",
        e
    ))?);
    assert!(!verify_password("wrong-pass", &auth).map_err(|e| sn_err!(
        SnErrorCode::Failed,
        "verify failed: {:?}",
        e
    ))?);

    // 不支持的算法 → 错误，而非 false。
    let mut bad = auth.clone();
    bad.password_algo = "plaintext".to_string();
    assert!(verify_password("hunter2", &bad).is_err());

    Ok(())
}

/// 用户状态机：`set_user_state` 写入 active/suspended/deleted/banned；
/// 置非 active 时自动撤销该用户 session；active 不撤销。
#[tokio::test]
async fn test_set_user_state_revokes_sessions() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("state-code").await?;
    assert!(
        db.register_user(
            "state-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    // active → active：session 保留。
    db.create_account_session("sess-keep", "alice", "sn-refresh", 1, 100)
        .await?;
    db.set_user_state("alice", UserState::Active).await?;
    assert_eq!(
        db.get_account_session("sess-keep").await?.unwrap().state,
        SESSION_ACTIVE
    );

    // 逐个非 active 状态：写库 + 撤销 session。
    for (state, label) in [
        (UserState::Suspended, "suspended"),
        (UserState::Deleted, "deleted"),
        (UserState::Banned, "banned"),
    ] {
        // 重新发一个活跃 session。
        let sid = format!("sess-{label}");
        db.create_account_session(&sid, "alice", "sn-refresh", 1, 100)
            .await?;
        db.set_user_state("alice", state).await?;

        let stored: String =
            sqlx::query_scalar("SELECT state FROM users WHERE username = 'alice'")
                .fetch_one(&db.pool)
                .await
                .map_err(|e| SqliteSnAuthDB::db_err("read user state failed", e))?;
        assert_eq!(stored, label);

        let session = db.get_account_session(&sid).await?.unwrap();
        assert_eq!(
            session.state, SESSION_REVOKED,
            "{label} must revoke session"
        );
        assert!(session.revoked_at.is_some());
    }

    Ok(())
}

// ---- §3.2 session（account_sessions）----

/// session 生命周期：create/get/revoke/revoke_user_sessions 语义与计数。
#[tokio::test]
async fn test_account_session_lifecycle_and_counts() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;

    // 未知 session → None。
    assert!(db.get_account_session("missing").await?.is_none());
    // passwordless user 不再是合法状态：session 前置账号走完整注册。
    for username in ["alice", "bob"] {
        let code = format!("session-code-{username}");
        db.insert_activation_code(code.as_str()).await?;
        assert!(
            db.register_user(
                code.as_str(),
                username,
                format!("{username}@example.com").as_str(),
                "h",
                "s",
                "pbkdf2",
            )
            .await?
        );
    }

    db.create_account_session("a1", "alice", "sn-refresh", 1, 100)
        .await?;
    db.create_account_session("a2", "alice", "sn-refresh", 2, 100)
        .await?;
    db.create_account_session("b1", "bob", "sn-refresh", 3, 100)
        .await?;

    let s = db.get_account_session("a1").await?.unwrap();
    assert_eq!(s.username, "alice");
    assert_eq!(s.token_aud, "sn-refresh");
    assert_eq!(s.state, SESSION_ACTIVE);
    assert_eq!(s.issued_at, 1);
    assert_eq!(s.expires_at, 100);
    assert!(s.revoked_at.is_none());

    // 单条撤销。
    db.revoke_account_session("a1", 50).await?;
    let s = db.get_account_session("a1").await?.unwrap();
    assert_eq!(s.state, SESSION_REVOKED);
    assert_eq!(s.revoked_at, Some(50));

    // 批量撤销只命中 alice 的活跃 session（a1 已撤销，仅 a2 计入）。
    assert_eq!(db.revoke_user_sessions("alice", 60).await?, 1);
    assert_eq!(
        db.get_account_session("a2").await?.unwrap().state,
        SESSION_REVOKED
    );
    // bob 不受影响。
    assert_eq!(
        db.get_account_session("b1").await?.unwrap().state,
        SESSION_ACTIVE
    );

    // 再次批量撤销 alice：已无活跃 session → 0。
    assert_eq!(db.revoke_user_sessions("alice", 70).await?, 0);

    Ok(())
}

// ---- §3.3 user_domain + PKX proof ----

/// `canonical_user_domain` / `pkx_record_name` / `pkx_value` / `txt_matches_pkx` helper 稳定性。
#[test]
fn test_user_domain_helpers_are_stable() {
    // 去 `*.` 前缀、小写、去尾点。
    assert_eq!(
        canonical_user_domain("*.Example.COM."),
        Some("example.com".to_string())
    );
    assert_eq!(
        canonical_user_domain("  API.Example.com  "),
        Some("api.example.com".to_string())
    );
    assert_eq!(
        canonical_user_domain("example.com"),
        Some("example.com".to_string())
    );
    // 空 / 仅点 / 仅通配 → None。
    assert_eq!(canonical_user_domain("   "), None);
    assert_eq!(canonical_user_domain("."), None);
    assert_eq!(canonical_user_domain("*."), None);

    // 派生 helper 同输入恒等（无 nonce / exp）。
    assert_eq!(pkx_record_name("example.com"), "_pkx.example.com");
    assert_eq!(
        pkx_value("owner-key").unwrap(),
        pkx_value("owner-key").unwrap()
    );
    assert_eq!(pkx_value("  owner-key  ").unwrap(), "PKX(owner-key)");
    assert!(pkx_value("   ").is_err());

    // `sn_user.pkx` 归一：JWK JSON → x 分量；`PKX=<x>[:...];` → <x>。
    assert_eq!(
        pkx_value(r#"{"crv":"Ed25519","kty":"OKP","x":"alice-x-component"}"#).unwrap(),
        "PKX(alice-x-component)"
    );
    assert_eq!(
        pkx_source_of("PKX=alice-x-component:bns:alice;").as_deref(),
        Some("alice-x-component")
    );
    assert_eq!(pkx_source_of("raw-x;").as_deref(), Some("raw-x"));
    assert_eq!(pkx_source_of("  "), None);

    // TXT 比较容忍包裹引号与首尾空白。
    assert!(txt_matches_pkx("  \"PKX(owner-key)\"  ", "PKX(owner-key)"));
    assert!(!txt_matches_pkx("PKX(other)", "PKX(owner-key)"));
}

/// 状态机：activate → active + history；同 owner 重复激活仅刷新（无重复
/// 审计行）；unbind → revoked；重新激活 → 新 active 行 + 新审计行。
#[tokio::test]
async fn test_activate_binding_state_transitions_and_history() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("alice-code").await?;
    assert!(
        db.register_user(
            "alice-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    let binding = db
        .activate_user_domain_binding("alice", "Example.com.", "PKX(alice-owner-key)")
        .await?;
    assert_eq!(binding.domain, "example.com");
    assert_eq!(binding.pkx_record_name, "_pkx.example.com");
    assert_eq!(
        binding_state(&db, "example.com", "alice").await?,
        DOMAIN_BINDING_ACTIVE
    );
    assert_eq!(history_count(&db, "example.com", "alice").await?, 1);

    // 同 owner 重复激活：幂等刷新（pkx 可轮换），不追加审计行、不新增绑定行。
    db.activate_user_domain_binding("alice", "example.com", "PKX(alice-rotated-key)")
        .await?;
    assert_eq!(history_count(&db, "example.com", "alice").await?, 1);
    let active_rows: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_domain_bindings WHERE domain = 'example.com'",
    )
    .fetch_one(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("count binding rows failed", e))?;
    assert_eq!(active_rows, 1);
    assert_eq!(
        db.get_user_by_domain("example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("alice")
    );

    // unbind → revoked，history 保留；SN-DNS 侧 get_user_by_domain 不再命中
    // 该域名及其子域名。
    db.unbind_user_domain("alice", "example.com").await?;
    assert_eq!(
        binding_state(&db, "example.com", "alice").await?,
        DOMAIN_BINDING_REVOKED
    );
    assert!(db.get_user_by_domain("example.com").await?.is_none());
    assert!(db.get_user_by_domain("api.example.com").await?.is_none());
    assert_eq!(history_count(&db, "example.com", "alice").await?, 1);
    assert!(db
        .get_user_info("alice")
        .await?
        .unwrap()
        .user_domain
        .is_none());

    // 重新完成 proof 后再次激活：新 active 行 + 新审计行。
    db.activate_user_domain_binding("alice", "example.com", "PKX(alice-owner-key)")
        .await?;
    assert_eq!(
        binding_state(&db, "example.com", "alice").await?,
        DOMAIN_BINDING_ACTIVE
    );
    assert_eq!(history_count(&db, "example.com", "alice").await?, 2);

    Ok(())
}

/// Beta2.2 冲突规则：history 仅审计，不阻止接管；同域名旧 active binding
/// 被新 DNS owner supersede；父/子域名不互斥。非 active 用户不能激活。
#[tokio::test]
async fn test_history_is_audit_only_and_domains_are_not_exclusive() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    for (code, user) in [("a-code", "alice"), ("b-code", "bob")] {
        db.insert_activation_code(code).await?;
        assert!(
            db.register_user(
                code,
                user,
                &format!("{user}@example.com"),
                "h",
                "s",
                "pbkdf2",
            )
            .await?
        );
    }

    // alice 激活 example.com 后 unbind：留下 history 与 revoked 行。
    db.activate_user_domain_binding("alice", "example.com", "PKX(alice-key)")
        .await?;
    db.unbind_user_domain("alice", "example.com").await?;

    // history 不构成硬冲突：bob 能通过自己的 DNS proof 接管同一域名。
    db.activate_user_domain_binding("bob", "example.com", "PKX(bob-key)")
        .await?;
    assert_eq!(
        db.get_user_by_domain("example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("bob")
    );

    // 祖先/子域名不再互斥：alice 可绑定 bob 域名的子域，反向亦然。
    db.activate_user_domain_binding("alice", "api.example.com", "PKX(alice-key)")
        .await?;
    db.activate_user_domain_binding("alice", "com", "PKX(alice-key)")
        .await?;

    // 解析按最长 active binding 匹配。
    assert_eq!(
        db.get_user_by_domain("host.api.example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("alice")
    );
    assert_eq!(
        db.get_user_by_domain("www.example.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("bob")
    );
    assert_eq!(
        db.get_user_by_domain("other.com")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("alice")
    );

    // 非 active 用户不能激活绑定。
    db.set_user_state("bob", UserState::Suspended).await?;
    let err = db
        .activate_user_domain_binding("bob", "blocked.example.org", "PKX(bob-key)")
        .await
        .unwrap_err();
    assert_eq!(err.code(), SnErrorCode::Blocked);

    // 空 pkx 不能激活（proof 值必须由服务端算出）。
    let err = db
        .activate_user_domain_binding("alice", "empty.example.org", "  ")
        .await
        .unwrap_err();
    assert_eq!(err.code(), SnErrorCode::InvalidInput);

    Ok(())
}

/// `get_user_by_domain`：只查询 active binding，旧 `users.user_domain` 不再作为回退。
#[tokio::test]
async fn test_get_user_by_domain_longest_match_without_legacy_fallback() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("alice-code").await?;
    assert!(
        db.register_user(
            "alice-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    // alice 同时激活 example.com 与更具体的 sub.example.com。
    db.activate_user_domain_binding("alice", "example.com", "PKX(alice-key)")
        .await?;
    db.activate_user_domain_binding("alice", "sub.example.com", "PKX(alice-key)")
        .await?;

    // host.sub.example.com → 命中最长的 sub.example.com binding（同样属 alice）。
    let matched = db
        .get_user_by_domain("host.sub.example.com")
        .await?
        .unwrap();
    assert_eq!(matched.username.as_deref(), Some("alice"));
    assert_eq!(matched.user_domain.as_deref(), Some("sub.example.com"));
    db.set_user_state("alice", UserState::Suspended).await?;
    assert!(db
        .get_user_by_domain("host.sub.example.com")
        .await?
        .is_none());
    // 托管归属不随用户状态消失：SN 据此回答 revoked，而不是把域名当成未托管。
    let bound = db
        .get_user_by_domain_binding("host.sub.example.com")
        .await?
        .unwrap();
    assert_eq!(bound.username.as_deref(), Some("alice"));
    assert_eq!(bound.user_domain.as_deref(), Some("sub.example.com"));
    assert!(matches!(bound.state, UserState::Suspended));
    db.set_user_state("alice", UserState::Active).await?;
    assert!(db.get_user_by_domain("unrelated.org").await?.is_none());

    // breaking change：bob 仅在 users.user_domain 留有遗留域名、无 binding 行，不再命中。
    db.insert_activation_code("bob-code").await?;
    assert!(
        db.register_user("bob-code", "bob", "bob@example.com", "h", "s", "pbkdf2",)
            .await?
    );
    sqlx::query("UPDATE users SET user_domain = 'legacy.test' WHERE username = 'bob'")
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("set legacy domain failed", e))?;
    assert!(db.get_user_by_domain("host.legacy.test").await?.is_none());
    assert!(db
        .get_user_by_domain_binding("host.legacy.test")
        .await?
        .is_none());

    Ok(())
}

#[tokio::test]
async fn test_wrong_schema_version_is_rejected() -> SnResult<()> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let db_path = tmp_dir.path().join("sn_auth.sqlite3");
    let db_path_str = db_path.to_string_lossy().to_string();
    let db = SqliteSnAuthDB::new_by_path(db_path_str.as_str()).await?;
    sqlx::query(
        "CREATE TABLE sn_auth_schema (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                version INTEGER NOT NULL
             )",
    )
    .execute(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("create old schema marker failed", e))?;
    sqlx::query("INSERT INTO sn_auth_schema VALUES (1, 1)")
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("insert old schema marker failed", e))?;
    let error = db.initialize_database().await.unwrap_err();
    assert!(error
        .to_string()
        .contains("incompatible schema, recreate database"));
    Ok(())
}

/// fresh schema 写入 version 3，capabilities 报告 contract/schema 同版。
#[tokio::test]
async fn test_fresh_schema_and_capabilities_report_current_versions() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    let stored: i64 =
        sqlx::query_scalar("SELECT version FROM sn_auth_schema WHERE singleton_id = 1")
            .fetch_one(&db.pool)
            .await
            .map_err(|e| SqliteSnAuthDB::db_err("read schema version failed", e))?;
    assert_eq!(stored, SN_AUTH_DB_SCHEMA_VERSION as i64);

    let capabilities = db.capabilities().await?;
    assert_eq!(capabilities.contract_version, SN_AUTH_DB_CONTRACT_VERSION);
    assert_eq!(capabilities.schema_version, SN_AUTH_DB_SCHEMA_VERSION);
    assert_eq!(capabilities.contract_version, 4);
    assert_eq!(capabilities.schema_version, 3);
    Ok(())
}

/// 启动不变量：`users` 有行而 `user_auth` 无对应行（passwordless user）
/// 时 `initialize_database` 必须失败，不自动修复。
#[tokio::test]
async fn test_startup_rejects_passwordless_users() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("invariant-code").await?;
    assert!(
        db.register_user(
            "invariant-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );
    // 重放启动校验：完整账号通过。
    db.initialize_database().await?;

    // 模拟旧 contract / 中断流程留下的 passwordless user。
    sqlx::query("DELETE FROM user_auth WHERE username = 'alice'")
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("drop auth row failed", e))?;
    let error = db.initialize_database().await.unwrap_err();
    assert_eq!(error.code(), SnErrorCode::DBError);
    assert!(error.to_string().contains("AuthDB invariant violated"));
    assert!(error.to_string().contains("alice"));
    Ok(())
}

fn owner_key_req(active_code: &str, username: &str) -> RegisterUserWithOwnerKeyReq {
    RegisterUserWithOwnerKeyReq {
        active_code: active_code.to_string(),
        username: username.to_string(),
        email: format!("{username}@example.com"),
        password_hash: "hash".to_string(),
        password_salt: "salt".to_string(),
        password_algo: "pbkdf2".to_string(),
        public_key: format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{username}-x"}}"#),
        zone_config: "zone-cfg".to_string(),
        user_domain: None,
        sn_ips: None,
    }
}

/// owner-key 注册与普通注册同一不变量：users/user_auth/zone_info 原子成对，
/// 密码可走现有 PBKDF2 校验路径登录。
#[tokio::test]
async fn test_register_user_with_owner_key_creates_credentials_atomically() -> SnResult<()> {
    use crate::sn_auth_manager::{hash_password, verify_password, PASSWORD_ALGO};

    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("owner-code").await?;
    let (hash, salt) = hash_password("seed-pwd")
        .map_err(|e| sn_err!(SnErrorCode::Failed, "hash failed: {:?}", e))?;
    let mut req = owner_key_req("owner-code", "alice");
    req.password_hash = hash;
    req.password_salt = salt;
    req.password_algo = PASSWORD_ALGO.to_string();
    req.user_domain = Some("alice.me".to_string());
    assert!(db.register_user_with_owner_key(req).await?);

    let user = db.get_user_info("alice").await?.unwrap();
    assert_eq!(user.user_domain.as_deref(), Some("alice.me"));
    let auth = db.get_auth("alice").await?.unwrap();
    assert_eq!(auth.password_algo, PASSWORD_ALGO);
    assert!(verify_password("seed-pwd", &auth).map_err(|e| sn_err!(
        SnErrorCode::Failed,
        "verify failed: {:?}",
        e
    ))?);
    assert!(!verify_password("wrong-pwd", &auth).map_err(|e| sn_err!(
        SnErrorCode::Failed,
        "verify failed: {:?}",
        e
    ))?);
    assert_eq!(db.get_zone_info("alice").await?.unwrap().bns_name, "alice");
    assert!(!db.check_active_code("owner-code").await?);
    // 启动不变量校验通过（凭证与账号成对）。
    db.initialize_database().await?;

    // 缺失凭证的请求被拒绝：不存在"先建号后补密码"的入口。
    db.insert_activation_code("owner-code-2").await?;
    let mut incomplete = owner_key_req("owner-code-2", "bob");
    incomplete.password_hash = String::new();
    let error = db
        .register_user_with_owner_key(incomplete)
        .await
        .unwrap_err();
    assert_eq!(error.code(), SnErrorCode::InvalidInput);
    assert!(!db.is_user_exist("bob").await?);
    assert!(db.check_active_code("owner-code-2").await?);
    Ok(())
}

/// owner-key 注册的 `user_auth` INSERT 失败时整个事务回滚：
/// user/zone/domain/auth 均不存在，激活码未消费。
#[tokio::test]
async fn test_register_user_with_owner_key_rolls_back_on_auth_failure() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("atomic-code").await?;
    sqlx::query(
        "CREATE TRIGGER fail_user_auth_insert BEFORE INSERT ON user_auth
             BEGIN SELECT RAISE(ABORT, 'injected auth insert failure'); END",
    )
    .execute(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("create abort trigger failed", e))?;

    let mut req = owner_key_req("atomic-code", "alice");
    req.user_domain = Some("alice.me".to_string());
    let error = db.register_user_with_owner_key(req).await.unwrap_err();
    assert_eq!(error.code(), SnErrorCode::DBError);
    assert!(error.to_string().contains("injected auth insert failure"));

    assert!(!db.is_user_exist("alice").await?);
    assert!(db.get_auth("alice").await?.is_none());
    assert!(db.get_user_by_domain("alice.me").await?.is_none());
    let zone_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM zone_info WHERE username = 'alice'")
            .fetch_one(&db.pool)
            .await
            .map_err(|e| SqliteSnAuthDB::db_err("count zone rows failed", e))?;
    assert_eq!(zone_rows, 0);
    let binding_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_domain_bindings WHERE owner = 'alice'")
            .fetch_one(&db.pool)
            .await
            .map_err(|e| SqliteSnAuthDB::db_err("count binding rows failed", e))?;
    assert_eq!(binding_rows, 0);
    assert!(db.check_active_code("atomic-code").await?);

    // 排除注入故障后同一激活码可完整注册。
    sqlx::query("DROP TRIGGER fail_user_auth_insert")
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("drop abort trigger failed", e))?;
    let mut retry = owner_key_req("atomic-code", "alice");
    retry.user_domain = Some("alice.me".to_string());
    assert!(db.register_user_with_owner_key(retry).await?);
    assert!(db.get_auth("alice").await?.is_some());
    assert_eq!(
        db.get_user_by_domain("alice.me")
            .await?
            .unwrap()
            .username
            .as_deref(),
        Some("alice")
    );
    Ok(())
}

// ---- §3.4 zone_info ----

/// `update_zone_info` patch 语义：只改传入字段，其余保留；users 缓存同步。
#[tokio::test]
async fn test_zone_info_patch_only_changes_given_fields() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("zone-code").await?;
    assert!(
        db.register_user(
            "zone-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    // 初始整体写入。
    db.update_zone_info(
        "alice",
        ZoneInfoPatch {
            zone: Some("did:zone:alice".to_string()),
            self_cert: Some(true),
            sn_ips: Some("[\"1.2.3.4\"]".to_string()),
            ..Default::default()
        },
    )
    .await?;

    // relay_sn 已变为只读 assignment 投影。
    assert_eq!(
        db.update_zone_info(
            "alice",
            ZoneInfoPatch {
                relay_sn: Some("relay-a".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .code(),
        SnErrorCode::InvalidInput
    );
    assign_test_relay(&db, "alice").await?;
    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.relay_sn.as_deref(), Some("relay-a.example"));
    assert_eq!(zone.zone.as_deref(), Some("did:zone:alice"));
    assert!(zone.self_cert);
    assert_eq!(zone.sn_ips.as_deref(), Some("[\"1.2.3.4\"]"));
    // users 缓存同步。
    assert!(db.get_user_info("alice").await?.unwrap().self_cert);

    Ok(())
}

/// `get_zone_info` 缺 zone_info 行时返回默认值，不再从 `users.zone_config` 派生。
#[tokio::test]
async fn test_get_zone_info_without_legacy_user_cache_fallback() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("zone-code").await?;
    assert!(
        db.register_user(
            "zone-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    // 删 zone_info 行，并在 users 上留下旧 zone_config / self_cert。
    sqlx::query("DELETE FROM zone_info WHERE username = 'alice'")
        .execute(&db.pool)
        .await
        .map_err(|e| SqliteSnAuthDB::db_err("delete zone_info failed", e))?;
    sqlx::query(
        "UPDATE users SET zone_config = 'did:zone:legacy', self_cert = 1 WHERE username = 'alice'",
    )
    .execute(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("update user cache failed", e))?;

    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.username, "alice");
    assert_eq!(zone.bns_name, "alice");
    assert!(zone.zone.is_none());
    assert!(!zone.self_cert);

    // 完全未知用户 → 默认值（不报错）。
    let zone = db.get_zone_info("ghost").await?.unwrap();
    assert_eq!(zone.username, "ghost");
    assert!(zone.zone.is_none());
    assert!(!zone.self_cert);

    Ok(())
}

/// `update_zone_relay_sn` 不再允许维护第二份真相；assignment 通过 join 投影。
#[tokio::test]
async fn test_zone_relay_is_read_only_assignment_projection() -> SnResult<()> {
    let (_tmp_dir, db) = new_test_db().await?;
    db.insert_activation_code("zone-code").await?;
    assert!(
        db.register_user(
            "zone-code",
            "alice",
            "alice@example.com",
            "h",
            "s",
            "pbkdf2",
        )
        .await?
    );

    assert_eq!(
        db.update_zone_relay_sn("alice", "relay-a", Some("v2"))
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::InvalidInput
    );
    assign_test_relay(&db, "alice").await?;
    let zone = db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone.relay_sn.as_deref(), Some("relay-a.example"));
    assert_eq!(zone.relay.unwrap().generation, 1);

    assert_eq!(
        db.update_zone_relay_sn("", "relay-a", None)
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::InvalidInput
    );
    assert_eq!(
        db.update_zone_relay_sn("alice", "  ", None)
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::InvalidInput
    );

    assert_eq!(
        db.update_zone_relay_sn("ghost-zone", "relay-b", None)
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::InvalidInput
    );
    let zone = db.get_zone_info("ghost-zone").await?.unwrap();
    assert!(zone.relay_sn.is_none());

    Ok(())
}

/// 指定 (domain, owner) 最新一行绑定的状态。
async fn binding_state(db: &SqliteSnAuthDB, domain: &str, owner: &str) -> SnResult<String> {
    sqlx::query_scalar(
        "SELECT state FROM user_domain_bindings
             WHERE domain = ?1 AND owner = ?2
             ORDER BY id DESC LIMIT 1",
    )
    .bind(domain)
    .bind(owner)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("read binding state failed", e))
}

async fn history_count(db: &SqliteSnAuthDB, domain: &str, owner: &str) -> SnResult<i64> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_domain_history WHERE domain = ?1 AND owner = ?2",
    )
    .bind(domain)
    .bind(owner)
    .fetch_one(&db.pool)
    .await
    .map_err(|e| SqliteSnAuthDB::db_err("count history failed", e))
}
