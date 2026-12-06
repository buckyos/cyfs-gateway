use super::*;
use crate::{SnAuthDB, SqliteSnAuthDB, ZoneInfoPatch};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicUsizeOrdering};

struct TestGeoIpResolver {
    info: Option<GeoIpInfo>,
    fail: bool,
    calls: AtomicUsize,
}

impl TestGeoIpResolver {
    fn new(info: Option<GeoIpInfo>) -> Self {
        Self {
            info,
            fail: false,
            calls: AtomicUsize::new(0),
        }
    }

    fn failing() -> Self {
        Self {
            info: None,
            fail: true,
            calls: AtomicUsize::new(0),
        }
    }
}

#[async_trait::async_trait]
impl GeoIpResolver for TestGeoIpResolver {
    async fn lookup(&self, _ip: IpAddr) -> SnResult<Option<GeoIpInfo>> {
        self.calls.fetch_add(1, AtomicUsizeOrdering::Relaxed);
        if self.fail {
            Err(sn_err!(SnErrorCode::Failed, "test GeoIP failure"))
        } else {
            Ok(self.info.clone())
        }
    }
}

async fn temp_mgr() -> SnResult<(tempfile::TempDir, SqliteSnRelayManager)> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let db_path = tmp_dir.path().join("sn_relay_mgr.sqlite3");
    let mgr = SqliteSnRelayManager::new_by_path(db_path.to_string_lossy().as_ref()).await?;
    mgr.initialize_database().await?;
    Ok((tmp_dir, mgr))
}

fn node(relay_id: &str, relay_sn: &str, region: &str) -> RelayNodeRegistration {
    RelayNodeRegistration {
        relay_id: relay_id.to_string(),
        relay_sn: relay_sn.to_string(),
        ips: [
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ],
        public_host: relay_sn.to_string(),
        http_endpoint: Some(format!("https://{}", relay_sn)),
        rtcp_endpoint: Some(format!("rtcp://{}:443", relay_sn)),
        region: Some(region.to_string()),
        isp: None,
        tags: vec!["edge".to_string()],
        capabilities: vec!["http_relay".to_string(), "rtcp_relay".to_string()],
        status: None,
        capacity_score: Some(100),
    }
}

fn allocation_req(
    zone: &str,
    preferred_region: Option<&str>,
    source_ip: Option<IpAddr>,
) -> AllocateZoneRelayReq {
    AllocateZoneRelayReq {
        zone: zone.to_string(),
        preferred_region: preferred_region.map(ToString::to_string),
        source_ip,
        reason: "register".to_string(),
        source_version: Some("test-v1".to_string()),
    }
}

fn geo(country_code: &str, province: &str, city: &str, isp: &str) -> GeoIpInfo {
    GeoIpInfo {
        country_code: Some(country_code.to_string()),
        country: None,
        province: Some(province.to_string()),
        city: Some(city.to_string()),
        isp: Some(isp.to_string()),
    }
}

#[tokio::test]
async fn test_node_ip_map_roundtrips_all_address_families_and_revision() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    let cases = [
        (
            "relay-v4",
            [
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "198.51.100.10".parse::<IpAddr>().unwrap(),
            ],
        ),
        (
            "relay-dual",
            [
                "192.0.2.11".parse::<IpAddr>().unwrap(),
                "2001:db8::11".parse::<IpAddr>().unwrap(),
            ],
        ),
        (
            "relay-v6",
            [
                "2001:db8::12".parse::<IpAddr>().unwrap(),
                "2001:db8::13".parse::<IpAddr>().unwrap(),
            ],
        ),
    ];
    for (relay_id, ips) in cases {
        let mut registration = node(relay_id, &format!("{relay_id}.example"), "test");
        registration.ips = ips;
        let stored = mgr.register_relay_node(registration).await?;
        assert_eq!(stored.ips, ips);
    }

    let snapshot = mgr
        .get_relay_nodes_ip_map(RelayNodeIpMapReq::default())
        .await?
        .unwrap();
    assert_eq!(snapshot.revision, 3);
    assert_eq!(
        snapshot
            .nodes
            .iter()
            .map(|node| node.relay_id.as_str())
            .collect::<Vec<_>>(),
        vec!["relay-dual", "relay-v4", "relay-v6"]
    );
    assert!(mgr
        .get_relay_nodes_ip_map(RelayNodeIpMapReq {
            if_revision: Some(snapshot.revision),
        })
        .await?
        .is_none());

    let updated_ips = [
        "203.0.113.20".parse().unwrap(),
        "2001:db8::20".parse().unwrap(),
    ];
    mgr.update_relay_node_addresses(RelayNodeAddressUpdate {
        relay_id: "relay-dual".to_string(),
        ips: updated_ips,
    })
    .await?;
    let updated = mgr
        .get_relay_nodes_ip_map(RelayNodeIpMapReq {
            if_revision: Some(snapshot.revision),
        })
        .await?
        .unwrap();
    assert_eq!(updated.revision, 4);
    assert_eq!(updated.nodes.len(), 3);
    assert_eq!(
        updated
            .nodes
            .iter()
            .find(|node| node.relay_id == "relay-dual")
            .unwrap()
            .ips,
        updated_ips
    );

    mgr.heartbeat_relay_node(RelayHeartbeat {
        relay_id: "relay-dual".to_string(),
        status: None,
        current_load: Some(5),
        capacity_score: None,
        drain_until: None,
        http_endpoint: None,
        rtcp_endpoint: None,
    })
    .await?;
    assert!(mgr
        .get_relay_nodes_ip_map(RelayNodeIpMapReq {
            if_revision: Some(updated.revision),
        })
        .await?
        .is_none());
    mgr.heartbeat_relay_node(RelayHeartbeat {
        relay_id: "relay-dual".to_string(),
        status: Some(RelayNodeStatus::Draining),
        current_load: None,
        capacity_score: None,
        drain_until: Some(100),
        http_endpoint: None,
        rtcp_endpoint: None,
    })
    .await?;
    assert_eq!(
        mgr.get_relay_nodes_ip_map(RelayNodeIpMapReq {
            if_revision: Some(updated.revision),
        })
        .await?
        .unwrap()
        .revision,
        5
    );
    Ok(())
}

#[tokio::test]
async fn test_node_ip_map_rejects_incomplete_or_noncanonical_storage() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-a", "relay-a.example", "test"))
        .await?;
    sqlx::query(
        "UPDATE relay_node_addresses SET ip = '2001:0db8::10'
             WHERE relay_id = 'relay-a' AND slot = 1",
    )
    .execute(&mgr.pool)
    .await
    .map_err(|e| SqliteSnRelayManager::db_err("corrupt test relay address failed", e))?;
    assert_eq!(
        mgr.get_relay_nodes_ip_map(RelayNodeIpMapReq::default())
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::DBError
    );

    sqlx::query(
        "DELETE FROM relay_node_addresses
             WHERE relay_id = 'relay-a' AND slot = 1",
    )
    .execute(&mgr.pool)
    .await
    .map_err(|e| SqliteSnRelayManager::db_err("delete test relay address failed", e))?;
    assert_eq!(
        mgr.get_relay_nodes_ip_map(RelayNodeIpMapReq::default())
            .await
            .unwrap_err()
            .code(),
        SnErrorCode::DBError
    );
    Ok(())
}

#[tokio::test]
async fn test_allocate_prefers_normalized_region_over_geoip() -> SnResult<()> {
    let (_tmp_dir, base_mgr) = temp_mgr().await?;
    let resolver = Arc::new(TestGeoIpResolver::new(Some(geo(
        "DE",
        "Berlin",
        "Berlin",
        "Example ISP",
    ))));
    let mgr = base_mgr.with_geo_ip_resolver(resolver.clone());
    mgr.register_relay_node(node("relay-us", "relay-us.example", "us-west"))
        .await?;
    mgr.register_relay_node(node("relay-de", "relay-de.example", "de"))
        .await?;

    let assignment = mgr
        .allocate_zone_relay(allocation_req(
            "alice",
            Some(" US_WEST "),
            Some("8.8.8.8".parse().unwrap()),
        ))
        .await?;
    assert_eq!(assignment.relay_id, "relay-us");
    assert_eq!(assignment.source, RelayAssignmentSource::Auto);
    assert_eq!(
        assignment.reason.as_deref(),
        Some("register;rule=preferred_region")
    );
    assert_eq!(resolver.calls.load(AtomicUsizeOrdering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn test_allocate_uses_geoip_when_region_is_missing_or_unknown() -> SnResult<()> {
    let (_tmp_dir, base_mgr) = temp_mgr().await?;
    let resolver = Arc::new(TestGeoIpResolver::new(Some(geo(
        "DE",
        "Berlin",
        "Berlin",
        "Example ISP",
    ))));
    let mgr = base_mgr.with_geo_ip_resolver(resolver);
    mgr.register_relay_node(node("relay-us", "relay-us.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-de", "relay-de.example", "de"))
        .await?;

    let missing = mgr
        .allocate_zone_relay(allocation_req(
            "alice",
            None,
            Some("8.8.8.8".parse().unwrap()),
        ))
        .await?;
    let unknown = mgr
        .allocate_zone_relay(allocation_req(
            "bob",
            Some("moon-1"),
            Some("8.8.4.4".parse().unwrap()),
        ))
        .await?;
    assert_eq!(missing.relay_id, "relay-de");
    assert_eq!(unknown.relay_id, "relay-de");
    assert_eq!(
        unknown.reason.as_deref(),
        Some("register;rule=geo_country_code")
    );
    Ok(())
}

#[tokio::test]
async fn test_private_ip_skips_geoip_and_uses_configured_fallback() -> SnResult<()> {
    let (_tmp_dir, base_mgr) = temp_mgr().await?;
    let resolver = Arc::new(TestGeoIpResolver::new(Some(geo(
        "US",
        "California",
        "San Francisco",
        "Example ISP",
    ))));
    let mgr = base_mgr
        .with_allocation_config(RelayAllocationConfig {
            fallback_relays: vec!["relay-b".to_string()],
            ..Default::default()
        })
        .with_geo_ip_resolver(resolver.clone());
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-b", "relay-b.example", "eu"))
        .await?;

    let assignment = mgr
        .allocate_zone_relay(allocation_req(
            "alice",
            None,
            Some("192.168.1.8".parse().unwrap()),
        ))
        .await?;
    assert_eq!(assignment.relay_id, "relay-b");
    assert_eq!(assignment.reason.as_deref(), Some("register;rule=fallback"));
    assert_eq!(resolver.calls.load(AtomicUsizeOrdering::Relaxed), 0);
    assert_eq!(mgr.allocation_metrics().fallbacks, 1);
    Ok(())
}

#[tokio::test]
async fn test_geoip_failure_degrades_to_fallback() -> SnResult<()> {
    let (_tmp_dir, base_mgr) = temp_mgr().await?;
    let mgr = base_mgr.with_geo_ip_resolver(Arc::new(TestGeoIpResolver::failing()));
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    let assignment = mgr
        .allocate_zone_relay(allocation_req(
            "alice",
            None,
            Some("8.8.8.8".parse().unwrap()),
        ))
        .await?;
    assert_eq!(assignment.relay_id, "relay-a");
    assert_eq!(mgr.allocation_metrics().geoip_failures, 1);
    Ok(())
}

#[tokio::test]
async fn test_unavailable_fallback_records_retryable_pending_state() -> SnResult<()> {
    let (_tmp_dir, base_mgr) = temp_mgr().await?;
    let mgr = base_mgr.with_allocation_config(RelayAllocationConfig {
        fallback_relays: vec!["relay-b".to_string()],
        ..Default::default()
    });
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-b", "relay-b.example", "eu"))
        .await?;
    mgr.heartbeat_relay_node(RelayHeartbeat {
        relay_id: "relay-b".to_string(),
        status: Some(RelayNodeStatus::Disabled),
        current_load: None,
        capacity_score: None,
        drain_until: None,
        http_endpoint: None,
        rtcp_endpoint: None,
    })
    .await?;

    let error = mgr
        .allocate_zone_relay(allocation_req("alice", Some("unknown"), None))
        .await
        .unwrap_err();
    assert_eq!(error.code(), SnErrorCode::NotFound);
    assert!(error.msg().contains("no_relay_available"));
    let pending = mgr.get_pending_allocation("alice").await?.unwrap();
    assert_eq!(pending.attempts, 1);
    assert_eq!(pending.preferred_region.as_deref(), Some("unknown"));
    assert!(pending.last_error.contains("no_relay_available"));
    assert_eq!(mgr.allocation_metrics().failures, 1);
    mgr.heartbeat_relay_node(RelayHeartbeat {
        relay_id: "relay-b".to_string(),
        status: Some(RelayNodeStatus::Active),
        current_load: None,
        capacity_score: None,
        drain_until: None,
        http_endpoint: None,
        rtcp_endpoint: None,
    })
    .await?;
    assert!(mgr.get_pending_allocation("alice").await?.is_none());
    assert_eq!(
        mgr.get_zone_relay("alice").await?.unwrap().relay_id,
        "relay-b"
    );
    Ok(())
}

#[tokio::test]
async fn test_allocate_is_idempotent_and_concurrent_per_zone() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-us", "relay-us.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-eu", "relay-eu.example", "eu"))
        .await?;
    let mgr = Arc::new(mgr);

    let first_mgr = mgr.clone();
    let first = tokio::spawn(async move {
        first_mgr
            .allocate_zone_relay(allocation_req("alice", Some("us"), None))
            .await
    });
    let second_mgr = mgr.clone();
    let second = tokio::spawn(async move {
        second_mgr
            .allocate_zone_relay(allocation_req("alice", Some("eu"), None))
            .await
    });
    let first = first.await.unwrap()?;
    let second = second.await.unwrap()?;
    assert_eq!(first.relay_id, second.relay_id);
    assert_eq!(first.generation, 1);
    assert_eq!(second.generation, 1);

    let retry = mgr
        .allocate_zone_relay(allocation_req("alice", Some("unknown"), None))
        .await?;
    assert_eq!(retry.relay_id, first.relay_id);
    assert_eq!(retry.generation, 1);
    assert!(mgr.get_pending_allocation("alice").await?.is_none());
    Ok(())
}

#[tokio::test]
async fn test_register_assign_and_get() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    let relay = mgr
        .register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    assert_eq!(relay.status, RelayNodeStatus::Active);

    let assignment = mgr
        .assign_zone_relay(AssignZoneRelayReq {
            zone: "alice".to_string(),
            relay_id: Some("relay-a".to_string()),
            relay_sn: None,
            from_ip: None,
            region: None,
            source: RelayAssignmentSource::Admin,
            reason: Some("test".to_string()),
            sticky_until: None,
            lease_expires_at: None,
            backup_relay_id: None,
            source_version: Some("v1".to_string()),
        })
        .await?;

    assert_eq!(assignment.generation, 1);
    assert_eq!(assignment.relay_sn, "relay-a.example");
    assert_eq!(
        mgr.get_zone_relay("alice").await?.unwrap().relay_id,
        "relay-a"
    );
    assert!(mgr.zone_belongs_to_relay("alice", "relay-a").await?);

    Ok(())
}

#[tokio::test]
async fn test_admission_redirect_and_allow() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-b", "relay-b.example", "us"))
        .await?;
    let assignment = mgr
        .assign_zone_relay(AssignZoneRelayReq {
            zone: "alice".to_string(),
            relay_id: Some("relay-a".to_string()),
            relay_sn: None,
            from_ip: None,
            region: None,
            source: RelayAssignmentSource::Admin,
            reason: Some("test".to_string()),
            sticky_until: None,
            lease_expires_at: None,
            backup_relay_id: None,
            source_version: None,
        })
        .await?;

    let redirect = mgr
        .check_relay_admission(RelayAdmissionReq {
            request_id: Some("req-1".to_string()),
            relay_id: "relay-b".to_string(),
            zone: "alice".to_string(),
            device_name: Some("ood1".to_string()),
            did: Some("did:dev:alice-ood1".to_string()),
            auth_context: Some("Device(alice, ood1, did:dev:alice-ood1)".to_string()),
            assignment_generation: Some(assignment.generation),
            observed_ip: Some("1.2.3.4".to_string()),
        })
        .await?;
    assert_eq!(redirect.decision, RelayAdmissionDecisionKind::Redirect);
    assert_eq!(redirect.reason, RelayAdmissionReason::WrongRelay);
    assert_eq!(
        redirect.expected_relay_sn.as_deref(),
        Some("relay-a.example")
    );

    let allowed = mgr
        .check_relay_admission(RelayAdmissionReq {
            request_id: Some("req-2".to_string()),
            relay_id: "relay-a".to_string(),
            zone: "alice".to_string(),
            device_name: Some("ood1".to_string()),
            did: Some("did:dev:alice-ood1".to_string()),
            auth_context: Some("Device(alice, ood1, did:dev:alice-ood1)".to_string()),
            assignment_generation: Some(assignment.generation),
            observed_ip: Some("1.2.3.4".to_string()),
        })
        .await?;
    assert_eq!(allowed.decision, RelayAdmissionDecisionKind::Allow);
    assert!(allowed.admission_expires_at.is_some());

    Ok(())
}

#[tokio::test]
async fn test_draining_relay_rejects_admission_and_auto_assignment_skips_it() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-b", "relay-b.example", "us"))
        .await?;
    let assignment = mgr
        .assign_zone_relay(AssignZoneRelayReq {
            zone: "alice".to_string(),
            relay_id: Some("relay-a".to_string()),
            relay_sn: None,
            from_ip: None,
            region: None,
            source: RelayAssignmentSource::Admin,
            reason: Some("test".to_string()),
            sticky_until: None,
            lease_expires_at: None,
            backup_relay_id: None,
            source_version: None,
        })
        .await?;

    mgr.heartbeat_relay_node(RelayHeartbeat {
        relay_id: "relay-a".to_string(),
        status: Some(RelayNodeStatus::Draining),
        current_load: Some(1),
        capacity_score: None,
        drain_until: Some(SqliteSnRelayManager::now_secs() + 60),
        http_endpoint: None,
        rtcp_endpoint: None,
    })
    .await?;

    let rejected = mgr
        .check_relay_admission(RelayAdmissionReq {
            request_id: Some("req-drain".to_string()),
            relay_id: "relay-a".to_string(),
            zone: "alice".to_string(),
            device_name: None,
            did: None,
            auth_context: None,
            assignment_generation: Some(assignment.generation),
            observed_ip: None,
        })
        .await?;
    assert_eq!(rejected.decision, RelayAdmissionDecisionKind::Reject);
    assert_eq!(rejected.reason, RelayAdmissionReason::RelayDraining);

    let auto_assigned = mgr
        .assign_zone_relay(AssignZoneRelayReq::auto("bob"))
        .await?;
    assert_eq!(auto_assigned.relay_id, "relay-b");

    Ok(())
}

#[tokio::test]
async fn test_current_schema_reopens_with_data() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.initialize_database().await?;
    assert!(mgr.get_relay_node("relay-a").await?.is_some());
    Ok(())
}

#[tokio::test]
async fn test_unsupported_relay_schema_is_rejected_without_changes() -> SnResult<()> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let db_path = tmp_dir.path().join("sn_relay_mgr.sqlite3");
    let mgr = SqliteSnRelayManager::new_by_path(db_path.to_string_lossy().as_ref()).await?;
    sqlx::query(
        "CREATE TABLE relay_assignments (
                zone TEXT PRIMARY KEY,
                relay_id TEXT NOT NULL,
                relay_sn TEXT NOT NULL,
                state TEXT NOT NULL,
                source TEXT NOT NULL,
                reason TEXT NULL,
                generation INTEGER NOT NULL,
                backup_relay_id TEXT NULL,
                sticky_until INTEGER NULL,
                lease_expires_at INTEGER NULL,
                migrated_from TEXT NULL,
                migration_deadline INTEGER NULL,
                source_version TEXT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            )",
    )
    .execute(&mgr.pool)
    .await
    .map_err(|e| SqliteSnRelayManager::db_err("create old relay table failed", e))?;
    sqlx::query(
        "INSERT INTO relay_assignments
                (zone, relay_id, relay_sn, state, source, generation, created_at, updated_at)
             VALUES ('alice', 'relay-a', 'relay-a.example', 'active', 'admin', 1, 1, 1)",
    )
    .execute(&mgr.pool)
    .await
    .map_err(|e| SqliteSnRelayManager::db_err("insert old relay row failed", e))?;

    let error = mgr.initialize_database().await.unwrap_err();
    assert_eq!(error.code(), SnErrorCode::DBError);

    let tables = sqlx::query_scalar::<_, String>(
        "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
    )
    .fetch_all(&mgr.pool)
    .await
    .map_err(|e| SqliteSnRelayManager::db_err("list tables failed", e))?;
    assert_eq!(tables, ["relay_assignments"]);
    let row =
        sqlx::query("SELECT relay_id, relay_sn FROM relay_assignments WHERE zone = 'alice'")
            .fetch_one(&mgr.pool)
            .await
            .map_err(|e| SqliteSnRelayManager::db_err("read old relay row failed", e))?;
    assert_eq!(row.get::<String, _>("relay_id"), "relay-a");
    assert_eq!(row.get::<String, _>("relay_sn"), "relay-a.example");
    Ok(())
}

#[tokio::test]
async fn test_migration_generation_and_complete() -> SnResult<()> {
    let (_tmp_dir, mgr) = temp_mgr().await?;
    mgr.register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    mgr.register_relay_node(node("relay-b", "relay-b.example", "us"))
        .await?;
    let initial = mgr
        .assign_zone_relay(AssignZoneRelayReq {
            zone: "alice".to_string(),
            relay_id: Some("relay-a".to_string()),
            relay_sn: None,
            from_ip: None,
            region: None,
            source: RelayAssignmentSource::Admin,
            reason: Some("test".to_string()),
            sticky_until: None,
            lease_expires_at: None,
            backup_relay_id: None,
            source_version: None,
        })
        .await?;

    let migrating = mgr
        .start_relay_migration(RelayMigrationReq {
            zone: "alice".to_string(),
            target_relay_id: Some("relay-b".to_string()),
            target_relay_sn: None,
            operator: Some("admin".to_string()),
            reason: Some("rebalance".to_string()),
            migration_deadline: None,
            source_version: Some("v2".to_string()),
        })
        .await?;
    assert_eq!(migrating.state, RelayAssignmentState::Migrating);
    assert_eq!(migrating.generation, initial.generation + 1);
    assert_eq!(migrating.migrated_from.as_deref(), Some("relay-a"));
    assert_eq!(migrating.relay_id, "relay-b");

    mgr.complete_relay_migration("alice", migrating.generation)
        .await?;
    let active = mgr.get_zone_relay("alice").await?.unwrap();
    assert_eq!(active.state, RelayAssignmentState::Active);
    assert!(active.migrated_from.is_none());

    Ok(())
}

#[tokio::test]
async fn test_auth_db_projects_assignment_into_zone_info() -> SnResult<()> {
    let tmp_dir = tempfile::tempdir()
        .map_err(|e| sn_err!(SnErrorCode::DBError, "create temp dir failed: {}", e))?;
    let auth_path = tmp_dir.path().join("sn_auth.sqlite3");
    let auth_db = SqliteSnAuthDB::new_by_path(auth_path.to_string_lossy().as_ref()).await?;
    auth_db.initialize_database().await?;
    auth_db.insert_activation_code("alice-code").await?;
    assert!(
        auth_db
            .register_user(
                "alice-code",
                "alice",
                "alice@example.com",
                "hash",
                "salt",
                "pbkdf2",
            )
            .await?
    );
    auth_db
        .update_zone_info(
            "alice",
            ZoneInfoPatch {
                zone: Some("alice.zone".to_string()),
                ..Default::default()
            },
        )
        .await?;

    auth_db
        .register_relay_node(node("relay-a", "relay-a.example", "us"))
        .await?;
    auth_db
        .assign_zone_relay(AssignZoneRelayReq {
            zone: "alice".to_string(),
            relay_id: Some("relay-a".to_string()),
            relay_sn: None,
            from_ip: None,
            region: None,
            source: RelayAssignmentSource::Admin,
            reason: Some("test".to_string()),
            sticky_until: None,
            lease_expires_at: None,
            backup_relay_id: None,
            source_version: Some("relay-v1".to_string()),
        })
        .await?;

    let zone_info = auth_db.get_zone_info("alice").await?.unwrap();
    assert_eq!(zone_info.relay_sn.as_deref(), Some("relay-a.example"));
    assert_eq!(
        zone_info
            .relay
            .as_ref()
            .map(|relay| relay.relay_id.as_str()),
        Some("relay-a")
    );

    Ok(())
}
