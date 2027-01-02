use super::nameinfo_to_rdata;
use crate::{
    DnsServerConfig, DnsServerContext, InnerDnsRecordManager, LocalDns, ProcessChainDnsServer,
    ProcessChainDnsServerFactory,
};
use async_trait::async_trait;
use cyfs_gateway_lib::server::DatagramServer;
use cyfs_gateway_lib::{
    ConnectionManager, DatagramInfo, DefaultLimiterManager, DnsAuthority, DnsQueryResult,
    GlobalCollectionManager, GlobalProcessChains, JsExternalsManager, NameServer, Server,
    ServerErrorCode, ServerFactory, ServerManager, ServerResult, StackContext, StackFactory,
    StatManager, TunnelManager, UdpStackConfig, UdpStackContext, UdpStackFactory,
};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_server::proto::rr::{Name, RData};
use name_client::NameInfo;
use name_lib::{EncodedDocument, DID};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

const EXISTING_WEB3_NAME: &str = "wugren2026.web3.buckyos.ai";
const WEB3_ZONE: &str = "web3.buckyos.ai";
const USER_ZONE: &str = "example.test";
const EXISTING_USER_NAME: &str = "www.example.test";

struct EmptyAaaaNameServer;

fn test_authority(zone_apex: &str) -> DnsAuthority {
    DnsAuthority {
        zone_apex: zone_apex.to_string(),
        primary_ns: "dns.buckyos.ai".to_string(),
        responsible_mailbox: "hostmaster.buckyos.ai".to_string(),
        soa_serial: 42,
        soa_refresh: 300,
        soa_retry: 60,
        soa_expire: 86_400,
        soa_minimum: 60,
        positive_ttl: 300,
    }
}

fn test_zone_for_name(name: &str) -> Option<&'static str> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    [WEB3_ZONE, USER_ZONE]
        .into_iter()
        .filter(|zone| name == *zone || name.ends_with(format!(".{}", zone).as_str()))
        .max_by_key(|zone| zone.len())
}

#[async_trait]
impl NameServer for EmptyAaaaNameServer {
    fn id(&self) -> String {
        "empty_aaaa".to_string()
    }

    async fn query_dns(
        &self,
        name: &str,
        record_type: &str,
        _from_ip: Option<IpAddr>,
    ) -> ServerResult<DnsQueryResult> {
        let normalized = name.trim_end_matches('.').to_ascii_lowercase();
        let Some(zone_apex) = test_zone_for_name(normalized.as_str()) else {
            let record_type =
                name_client::RecordType::from_str(record_type).ok_or_else(|| {
                    cyfs_gateway_lib::server_err!(
                        ServerErrorCode::InvalidParam,
                        "unsupported record type {}",
                        record_type
                    )
                })?;
            return self
                .query(name, Some(record_type), None)
                .await
                .map(DnsQueryResult::non_authoritative_answer);
        };
        let authority = test_authority(zone_apex);
        if normalized == "backend.web3.buckyos.ai" {
            return Ok(DnsQueryResult::TemporaryFailure {
                cause: "test backend unavailable".to_string(),
            });
        }
        let name_exists = normalized == zone_apex
            || normalized == EXISTING_WEB3_NAME
            || normalized == EXISTING_USER_NAME
            || normalized == "txt-only.web3.buckyos.ai";
        if !name_exists {
            return Ok(DnsQueryResult::AuthoritativeNxDomain { authority });
        }
        let record_type = record_type.to_ascii_uppercase();
        if normalized == zone_apex || !matches!(record_type.as_str(), "A" | "AAAA" | "TXT") {
            return Ok(DnsQueryResult::AuthoritativeNoData { authority });
        }
        if normalized == "txt-only.web3.buckyos.ai" && record_type != "TXT" {
            return Ok(DnsQueryResult::AuthoritativeNoData { authority });
        }

        let mut name_info = NameInfo::new(name);
        name_info.ttl = Some(300);
        match record_type.as_str() {
            "A" => name_info
                .address
                .push(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            "AAAA" => name_info
                .address
                .push(IpAddr::V6(Ipv6Addr::from_str("2001:db8::10").unwrap())),
            "TXT" => name_info.txt.push("authoritative-test".to_string()),
            _ => unreachable!(),
        }
        Ok(DnsQueryResult::Answer {
            name_info,
            authority: Some(authority),
        })
    }

    async fn query(
        &self,
        name: &str,
        record_type: Option<name_client::RecordType>,
        _from_ip: Option<IpAddr>,
    ) -> ServerResult<NameInfo> {
        match record_type.unwrap_or_default() {
            name_client::RecordType::A
                if name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(EXISTING_WEB3_NAME) =>
            {
                Ok(NameInfo::from_address(
                    name,
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
                ))
            }
            name_client::RecordType::A => Err(cyfs_gateway_lib::server_err!(
                ServerErrorCode::NotFound,
                "name not found"
            )),
            name_client::RecordType::AAAA => Ok(NameInfo::from_address_vec(name, vec![])),
            name_client::RecordType::CAA => Err(cyfs_gateway_lib::server_err!(
                ServerErrorCode::InvalidParam,
                "unsupported record type CAA"
            )),
            _ => Err(cyfs_gateway_lib::server_err!(
                ServerErrorCode::NotFound,
                "record type not found"
            )),
        }
    }

    async fn query_did(
        &self,
        _did: &DID,
        _fragment: Option<&str>,
        _from_ip: Option<IpAddr>,
    ) -> ServerResult<EncodedDocument> {
        Err(cyfs_gateway_lib::server_err!(
            ServerErrorCode::NotFound,
            "did not found"
        ))
    }
}

#[tokio::test]
async fn test_process_chain_dns_server_factory() {
    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
          return "server www.buckyos.com";
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let config = Arc::new(config);
    let server_mgr = Arc::new(ServerManager::new());
    let context = DnsServerContext::new(
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Arc::new(GlobalProcessChains::new()),
        Arc::new(JsExternalsManager::new()),
        GlobalCollectionManager::create(vec![]).await.unwrap(),
        InnerDnsRecordManager::new(),
    );
    let factory = ProcessChainDnsServerFactory::new();
    let ret = factory.create(config, Some(Arc::new(context))).await;
    assert!(ret.is_ok());
    let servers = ret.unwrap();
    assert_eq!(servers.len(), 2);
    assert!(servers
        .iter()
        .any(|server| matches!(server, Server::Datagram(_))));
    assert!(servers
        .iter()
        .any(|server| matches!(server, Server::Stream(_))));
}

async fn create_authoritative_test_server() -> (ProcessChainDnsServer, Arc<ServerManager>) {
    let server_mgr = Arc::new(ServerManager::new());
    server_mgr
        .add_server(Server::NameServer(Arc::new(EmptyAaaaNameServer)))
        .unwrap();
    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
          call resolve ${REQ.name} ${REQ.record_type} empty_aaaa && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        InnerDnsRecordManager::new(),
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await
    .unwrap();
    (server, server_mgr)
}

async fn create_authoritative_notfound_test_server(
) -> (ProcessChainDnsServer, Arc<ServerManager>) {
    let server_mgr = Arc::new(ServerManager::new());
    server_mgr
        .add_server(Server::NameServer(Arc::new(EmptyAaaaNameServer)))
        .unwrap();

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
          call resolve ${REQ.name} ${REQ.record_type} empty_aaaa && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        InnerDnsRecordManager::new(),
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await
    .unwrap();
    (server, server_mgr)
}

async fn query_wire(
    server: &ProcessChainDnsServer,
    name: &str,
    record_type: RecordType,
    protocol: hickory_proto::xfer::Protocol,
) -> Message {
    let _ = env_logger::builder().is_test(true).try_init();
    let mut message = Message::new();
    message.add_query(Query::query(Name::from_str(name).unwrap(), record_type));
    let data = server
        .handle(
            message.to_vec().unwrap().as_slice(),
            Some("127.0.0.1:53000".to_string()),
            None,
            protocol,
        )
        .await
        .unwrap();
    Message::from_vec(data.as_slice()).unwrap()
}

#[tokio::test]
async fn test_authoritative_positive_answers_set_aa_for_web3_and_user_domain() {
    let (server, _server_mgr) = create_authoritative_test_server().await;
    for name in [EXISTING_WEB3_NAME, EXISTING_USER_NAME] {
        for record_type in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let response = query_wire(
                &server,
                format!("{}.", name).as_str(),
                record_type,
                hickory_proto::xfer::Protocol::Udp,
            )
            .await;
            assert_eq!(response.response_code(), ResponseCode::NoError);
            assert!(response.header().authoritative(), "{name} {record_type}");
            assert!(!response.answers().is_empty(), "{name} {record_type}");
            assert!(response.name_servers().is_empty());
        }
    }
}

#[tokio::test]
async fn test_authoritative_negative_matrix_and_user_zone_soa_owner() {
    let (server, _server_mgr) = create_authoritative_test_server().await;
    for record_type in [
        RecordType::HTTPS,
        RecordType::SVCB,
        RecordType::CAA,
        RecordType::MX,
    ] {
        let response = query_wire(
            &server,
            "txt-only.web3.buckyos.ai.",
            record_type,
            hickory_proto::xfer::Protocol::Udp,
        )
        .await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        assert!(response.header().authoritative());
        assert!(response.answers().is_empty());
        assert_eq!(response.name_servers().len(), 1);
        assert_eq!(
            response.name_servers()[0].name().to_string(),
            "web3.buckyos.ai."
        );
    }

    let user_nodata = query_wire(
        &server,
        "www.example.test.",
        RecordType::MX,
        hickory_proto::xfer::Protocol::Udp,
    )
    .await;
    assert_eq!(user_nodata.response_code(), ResponseCode::NoError);
    assert!(user_nodata.header().authoritative());
    assert_eq!(
        user_nodata.name_servers()[0].name().to_string(),
        "example.test."
    );

    let user_nxdomain = query_wire(
        &server,
        "_missing.example.test.",
        RecordType::A,
        hickory_proto::xfer::Protocol::Udp,
    )
    .await;
    assert_eq!(user_nxdomain.response_code(), ResponseCode::NXDomain);
    assert!(user_nxdomain.header().authoritative());
    assert_eq!(
        user_nxdomain.name_servers()[0].name().to_string(),
        "example.test."
    );
}

#[tokio::test]
async fn test_nonconfigured_web3_shapes_are_never_authoritative() {
    let (server, _server_mgr) = create_authoritative_test_server().await;
    for name in [
        "alice.web3.example.net.",
        "web3.example.net.",
        "foo.web3.evil.test.",
    ] {
        let response = query_wire(
            &server,
            name,
            RecordType::A,
            hickory_proto::xfer::Protocol::Udp,
        )
        .await;
        assert!(!response.header().authoritative(), "{name}");
        assert!(response.name_servers().is_empty(), "{name}");
    }
}

#[tokio::test]
async fn test_authoritative_backend_failure_is_servfail() {
    let (server, _server_mgr) = create_authoritative_test_server().await;
    let response = query_wire(
        &server,
        "backend.web3.buckyos.ai.",
        RecordType::A,
        hickory_proto::xfer::Protocol::Udp,
    )
    .await;
    assert_eq!(response.response_code(), ResponseCode::ServFail);
    assert!(response.answers().is_empty());
    assert!(response.name_servers().is_empty());
}

#[tokio::test]
async fn test_chain_action_overrides_the_status_of_an_earlier_resolve() {
    let server_mgr = Arc::new(ServerManager::new());
    server_mgr
        .add_server(Server::NameServer(Arc::new(EmptyAaaaNameServer)))
        .unwrap();
    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
          call resolve ${REQ.name} ${REQ.record_type} empty_aaaa;
          eq ${RESOLVE_DNS_STATUS} "temporary_failure" && return "rcode refused";
          return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        InnerDnsRecordManager::new(),
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await
    .unwrap();
    for (name, expected) in [
        ("backend.web3.buckyos.ai.", ResponseCode::Refused),
        ("missing.web3.buckyos.ai.", ResponseCode::NXDomain),
    ] {
        let response = query_wire(
            &server,
            name,
            RecordType::A,
            hickory_proto::xfer::Protocol::Udp,
        )
        .await;
        assert_eq!(response.response_code(), expected, "{name}");
    }
}

#[tokio::test]
async fn test_authoritative_udp_tcp_have_identical_dns_semantics() {
    let (server, _server_mgr) = create_authoritative_test_server().await;
    for (name, record_type) in [
        (EXISTING_WEB3_NAME, RecordType::A),
        (EXISTING_USER_NAME, RecordType::MX),
        ("missing.web3.buckyos.ai", RecordType::CAA),
        ("backend.web3.buckyos.ai", RecordType::A),
    ] {
        let fqdn = format!("{}.", name);
        let udp = query_wire(
            &server,
            fqdn.as_str(),
            record_type,
            hickory_proto::xfer::Protocol::Udp,
        )
        .await;
        let tcp = query_wire(
            &server,
            fqdn.as_str(),
            record_type,
            hickory_proto::xfer::Protocol::Tcp,
        )
        .await;
        assert_eq!(udp.response_code(), tcp.response_code(), "{name}");
        assert_eq!(
            udp.header().authoritative(),
            tcp.header().authoritative(),
            "{name}"
        );
        assert_eq!(udp.answers(), tcp.answers(), "{name}");
        assert_eq!(udp.name_servers(), tcp.name_servers(), "{name}");
    }
}

#[tokio::test]
async fn test_authoritative_web3_zone_ns_query_returns_answer() {
    let (server, _server_mgr) = create_authoritative_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str("web3.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::NS);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::NS);
    match resp.answers()[0].data() {
        RData::NS(ns) => assert_eq!(ns.0.to_string(), "dns.buckyos.ai."),
        _ => panic!("expected NS answer"),
    }
}

#[tokio::test]
async fn test_authoritative_web3_zone_soa_query_returns_answer() {
    let (server, _server_mgr) = create_authoritative_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str("web3.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::SOA);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::SOA);
    match resp.answers()[0].data() {
        RData::SOA(soa) => {
            assert_eq!(soa.mname().to_string(), "dns.buckyos.ai.");
            assert_eq!(soa.rname().to_string(), "hostmaster.buckyos.ai.");
            assert_eq!(soa.serial(), 42);
        }
        _ => panic!("expected SOA answer"),
    }
}

#[tokio::test]
async fn test_authoritative_web3_zone_subdomain_ns_query_returns_nodata_with_soa() {
    let (server, _server_mgr) = create_authoritative_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str(format!("{}.", EXISTING_WEB3_NAME).as_str()).unwrap();
    let query = Query::query(name, RecordType::NS);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.name_servers().len(), 1);
    assert_eq!(resp.name_servers()[0].record_type(), RecordType::SOA);
}

#[tokio::test]
async fn test_authoritative_web3_zone_apex_missing_record_returns_nodata_with_soa() {
    let (server, _server_mgr) = create_authoritative_notfound_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str("web3.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::MX);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.name_servers().len(), 1);
    assert_eq!(resp.name_servers()[0].record_type(), RecordType::SOA);
}

#[tokio::test]
async fn test_authoritative_web3_zone_subdomain_unsupported_caa_returns_nodata() {
    let (server, _server_mgr) = create_authoritative_notfound_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str("wugren2026.web3.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::CAA);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.name_servers().len(), 1);
    assert_eq!(resp.name_servers()[0].record_type(), RecordType::SOA);
}

#[tokio::test]
async fn test_authoritative_web3_zone_nonexistent_subdomain_caa_returns_nxdomain() {
    let (server, _server_mgr) = create_authoritative_notfound_test_server().await;

    let mut message = Message::new();
    let name = Name::from_str("missing.web3.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::CAA);
    message.add_query(query);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NXDomain);
    assert!(resp.header().authoritative());
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.name_servers().len(), 1);
    assert_eq!(resp.name_servers()[0].record_type(), RecordType::SOA);
}

#[test]
fn test_nameinfo_to_rdata_caa_variants() {
    let mut name_info = NameInfo::new("web3.buckyos.ai");
    name_info.caa = vec![
        "0 issue \"letsencrypt.org\"".to_string(),
        "0 iodef \"mailto:ops@buckyos.ai\"".to_string(),
    ];

    let rdata = nameinfo_to_rdata("CAA", &name_info).unwrap();
    assert_eq!(rdata.len(), 2);
    assert!(matches!(rdata[0], RData::CAA(_)));
    assert!(matches!(rdata[1], RData::CAA(_)));

    let empty = nameinfo_to_rdata("CAA", &NameInfo::new("web3.buckyos.ai")).unwrap();
    assert!(empty.is_empty());

    let mut invalid = NameInfo::new("web3.buckyos.ai");
    invalid.caa = vec!["not-a-valid-caa".to_string()];
    assert!(nameinfo_to_rdata("CAA", &invalid).is_err());
}

#[test]
fn test_nameinfo_to_rdata_https_is_empty_success() {
    let rdata = nameinfo_to_rdata("HTTPS", &NameInfo::new("web3.buckyos.ai")).unwrap();
    assert!(rdata.is_empty());
}

#[test]
fn test_inner_dns_record_manager_caa_records() {
    let manager = InnerDnsRecordManager::new();
    manager
        .add_record("web3.buckyos.ai", "CAA", "0 issue \"letsencrypt.org\"")
        .unwrap();
    manager
        .add_record(
            "web3.buckyos.ai",
            "CAA",
            "0 iodef \"mailto:ops@buckyos.ai\"",
        )
        .unwrap();

    let name_info = manager.get_record("web3.buckyos.ai", "CAA").unwrap();
    assert_eq!(name_info.caa.len(), 2);
    assert!(name_info
        .caa
        .contains(&"0 issue \"letsencrypt.org\"".to_string()));

    manager.remove_record("web3.buckyos.ai", "CAA");
    assert!(manager.get_record("web3.buckyos.ai", "CAA").is_none());
}

#[test]
fn test_inner_dns_record_manager_removes_one_txt_value() {
    let manager = InnerDnsRecordManager::new();
    let name = "_acme-challenge.home.example.com";
    manager.add_record(name, "TXT", "apex").unwrap();
    manager.add_record(name, "TXT", "wildcard").unwrap();

    manager.remove_record_value(name, "TXT", "apex");
    assert_eq!(
        manager.get_record(name, "TXT").unwrap().txt,
        vec!["wildcard".to_string()]
    );

    manager.remove_record_value(name, "TXT", "wildcard");
    assert!(manager.get_record(name, "TXT").is_none());
}

#[tokio::test]
async fn test_process_chain_dns_server_local_dns() {
    let local_dns_content = r#"
["www.buckyos.com"]
ttl = 300
address = ["192.168.1.1"]
txt = [
"BOOT=eyJhbGciOiJFZERTQSJ9.eyJvb2RzIjpbInNuIl0sImV4cCI6MjA1ODgzODkzOX0.SGem2FBRB0H2TcRWBRJCsCg5PYXzHW9X9853UChV_qzWHHhKxunZ-emotSnr9HufjL7avGEos1ifRjl9KTrzBg;",
"PKX=qJdNEtscIYwTo-I0K7iPEt_UZdBDRd4r16jdBfNR0tM;",
"DEV=eyJhbGciOiJFZERTQSJ9.eyJuIjoic24iLCJ4IjoiRlB2WTNXWFB4dVdQWUZ1d09ZMFFiaDBPNy1oaEtyNnRhMWpUY1g5T1JQSSIsImV4cCI6MjA1ODgzODkzOX0._YKR0y6E4JQJXDEG12WWFfY1pXyxtdSuigERZQXphnQAarDM02JIoXLNtad80U7T7lO_A4z_HbNDRJ9hMGKhCA;"
]
caa = ["0 issue \"letsencrypt.org\""]

["_acme-challenge.web3.buckyos.com"]
ttl = 300
txt = ["challenge-token"]

["*.buckyos.com"]
ttl = 300
address = ["192.168.1.2"]

["*.sub.buckyos.com"]
ttl = 300
address = ["192.168.1.3"]


["mail.buckyos.com"]
ttl = 300
address = ["2600:1700:1150:9440:5cbb:f6ff:fe9e:eefa"]

        "#;
    let mut local_dns = tempfile::NamedTempFile::new().unwrap();
    local_dns.write_all(local_dns_content.as_bytes()).unwrap();
    let server_mgr = Arc::new(ServerManager::new());
    let dns_server = LocalDns::create(
        "local_dns".to_string(),
        local_dns.path().to_string_lossy().to_string(),
    );
    assert!(dns_server.is_ok());
    let dns_server = dns_server.unwrap();

    server_mgr
        .add_server(Server::NameServer(Arc::new(dns_server)))
        .unwrap();

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
           call resolve ${REQ.name} ${REQ.record_type} ttt && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let inner_record_manager = InnerDnsRecordManager::new();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        inner_record_manager,
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await;
    assert!(server.is_ok());
    let server = server.unwrap();

    let mut message = Message::new();

    // 添加查询
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::A);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.response_code(), ResponseCode::ServFail);

    let data = server
        .serve_datagram(
            msg_vec.as_slice(),
            DatagramInfo::new(Some("127.0.0.1:434".to_string())),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.response_code(), ResponseCode::ServFail);

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
           call resolve ${REQ.name} ${REQ.record_type} local_dns && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let inner_record_manager = InnerDnsRecordManager::new();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        inner_record_manager,
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await;
    assert!(server.is_ok());
    let server = server.unwrap();

    let mut message = Message::new();

    // 添加查询
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::A);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::A);
    assert_eq!(
        resp.answers()[0].data(),
        &RData::A(hickory_proto::rr::rdata::A(
            Ipv4Addr::from_str("192.168.1.1").unwrap()
        ))
    );

    let mut message = Message::new();
    let name = Name::from_str("1.1.168.192.in-addr.arpa.").unwrap();
    let query = Query::query(name, RecordType::PTR);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::PTR);
    match resp.answers()[0].data() {
        RData::PTR(ptr) => assert_eq!(ptr.0.to_string(), "www.buckyos.com."),
        _ => panic!("expected PTR answer"),
    }

    let mut message = Message::new();
    // 添加查询
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::TXT);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 3);
    assert_eq!(resp.answers()[0].record_type(), RecordType::TXT);

    let mut message = Message::new();
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::CAA);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::CAA);
    match resp.answers()[0].data() {
        RData::CAA(caa) => assert_eq!(caa.to_string(), "0 issue \"letsencrypt.org\""),
        _ => panic!("expected CAA answer"),
    }

    let mut message = Message::new();
    let name = Name::from_str("mail.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::CAA);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(resp.answers().len(), 0);

    let mut message = Message::new();
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::HTTPS);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(resp.answers().len(), 0);

    let mut message = Message::new();
    let name = Name::from_str("_acme-challenge.web3.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::TXT);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(None),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::TXT);

    let mut message = Message::new();
    // 添加查询
    let name = Name::from_str("www.buckyos1.com.").unwrap();
    let query = Query::query(name, RecordType::A);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(
            msg_vec.as_slice(),
            DatagramInfo::new(Some("127.0.0.1:434".to_string())),
        )
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 0);
    assert_eq!(resp.response_code(), ResponseCode::NXDomain);

    let data = server
        .serve_datagram(&msg_vec[..1], DatagramInfo::new(None))
        .await;
    assert!(data.is_err());

    let data = server
        .serve_datagram(&msg_vec[..msg_vec.len() - 1], DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 0);
}

#[tokio::test]
async fn test_process_chain_dns_server_empty_aaaa_returns_noerror() {
    let server_mgr = Arc::new(ServerManager::new());
    server_mgr
        .add_server(Server::NameServer(Arc::new(EmptyAaaaNameServer)))
        .unwrap();

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
           call resolve ${REQ.name} ${REQ.record_type} empty_aaaa && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        InnerDnsRecordManager::new(),
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await
    .unwrap();

    let mut message = Message::new();
    let name = Name::from_str("sn.buckyos.ai.").unwrap();
    let query = Query::query(name, RecordType::AAAA);
    message.add_query(query);
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let data = server
        .serve_datagram(
            message.to_vec().unwrap().as_slice(),
            DatagramInfo::new(Some("127.0.0.1:5353".to_string())),
        )
        .await
        .unwrap();
    let resp = Message::from_vec(data.as_slice()).unwrap();
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert_eq!(resp.answers().len(), 0);
}

#[tokio::test]
async fn test_process_chain_dns_server_query() {
    let local_dns_content = r#"
["www.buckyos.com"]
ttl = 300
address = ["192.168.1.1"]
txt = [
"THISISATEST",
"BOOT=eyJhbGciOiJFZERTQSJ9.eyJvb2RzIjpbInNuIl0sImV4cCI6MjA1ODgzODkzOX0.SGem2FBRB0H2TcRWBRJCsCg5PYXzHW9X9853UChV_qzWHHhKxunZ-emotSnr9HufjL7avGEos1ifRjl9KTrzBg;",
"PKX=qJdNEtscIYwTo-I0K7iPEt_UZdBDRd4r16jdBfNR0tM;",
"DEV=eyJhbGciOiJFZERTQSJ9.eyJuIjoic24iLCJ4IjoiRlB2WTNXWFB4dVdQWUZ1d09ZMFFiaDBPNy1oaEtyNnRhMWpUY1g5T1JQSSIsImV4cCI6MjA1ODgzODkzOX0._YKR0y6E4JQJXDEG12WWFfY1pXyxtdSuigERZQXphnQAarDM02JIoXLNtad80U7T7lO_A4z_HbNDRJ9hMGKhCA;"
]

["*.buckyos.com"]
ttl = 300
address = ["192.168.1.2"]

["*.sub.buckyos.com"]
ttl = 300
address = ["192.168.1.3"]


["mail.buckyos.com"]
ttl = 300
address = ["2600:1700:1150:9440:5cbb:f6ff:fe9e:eefa"]

        "#;
    let mut local_dns = tempfile::NamedTempFile::new().unwrap();
    local_dns.write_all(local_dns_content.as_bytes()).unwrap();
    let server_mgr = Arc::new(ServerManager::new());
    let dns_server = LocalDns::create(
        "local_dns".to_string(),
        local_dns.path().to_string_lossy().to_string(),
    );
    assert!(dns_server.is_ok());
    let dns_server = dns_server.unwrap();

    server_mgr
        .add_server(Server::NameServer(Arc::new(dns_server)))
        .unwrap();

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
           call resolve ${REQ.name} ${REQ.record_type} local_dns && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let global_process_chains = Arc::new(GlobalProcessChains::new());
    let context = DnsServerContext::new(
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        global_process_chains.clone(),
        Arc::new(JsExternalsManager::new()),
        GlobalCollectionManager::create(vec![]).await.unwrap(),
        InnerDnsRecordManager::new(),
    );
    let server_factory = ProcessChainDnsServerFactory::new();
    let ret = server_factory
        .create(Arc::new(config), Some(Arc::new(context)))
        .await;
    assert!(ret.is_ok());
    let servers = ret.unwrap();

    let server_manager = Arc::new(ServerManager::new());
    for server in servers {
        server_manager.add_server(server);
    }
    let stack_config = r#"
id: test_dns
bind: 127.0.0.1:9325
protocol: udp
hook_point:
  - id: main
    priority: 1
    blocks:
       - id: default
         block: |
            return "server test";
        "#;

    let stack_config: UdpStackConfig = serde_yaml_ng::from_str(stack_config).unwrap();
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();
    let stack = UdpStackFactory::new(ConnectionManager::new());
    let stack_context: Arc<dyn StackContext> = Arc::new(UdpStackContext::new(
        server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(global_process_chains.clone()),
        Some(collection_manager),
        Some(Arc::new(JsExternalsManager::new())),
    ));
    let ret = stack.create(Arc::new(stack_config), stack_context).await;
    assert!(ret.is_ok());
    let stack = ret.unwrap();
    stack.start().await;

    let config = r#"
type: dns
id: test
hook_point:
  - id: main
    priority: 1
    blocks:
      - id: main
        block: |
           call resolve ${REQ.name} ${REQ.record_type} "127.0.0.1:9325" && return;
        "#;
    let config: DnsServerConfig = serde_yaml_ng::from_str(config).unwrap();
    let inner_record_manager = InnerDnsRecordManager::new();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&server_mgr),
        TunnelManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        Some(GlobalCollectionManager::create(vec![]).await.unwrap()),
        config.hook_point,
        inner_record_manager,
        Some(Arc::new(JsExternalsManager::new())),
    )
    .await;
    assert!(server.is_ok());
    let server = server.unwrap();

    let mut message = Message::new();

    // 添加查询
    let name = Name::from_str("www.buckyos.com.").unwrap();
    let query = Query::query(name, RecordType::A);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 1);
    assert_eq!(resp.answers()[0].record_type(), RecordType::A);
    assert_eq!(
        resp.answers()[0].data(),
        &RData::A(hickory_proto::rr::rdata::A(
            Ipv4Addr::from_str("192.168.1.1").unwrap()
        ))
    );

    let mut message = Message::new();

    // 添加查询
    let name = Name::from_str("www.buckyos1.com.").unwrap();
    let query = Query::query(name, RecordType::A);
    message.add_query(query);

    // 设置DNSSEC标志
    message.set_authentic_data(true);
    message.set_checking_disabled(false);

    let msg_vec = message.to_vec();
    assert!(msg_vec.is_ok());
    let msg_vec = msg_vec.unwrap();

    let data = server
        .serve_datagram(msg_vec.as_slice(), DatagramInfo::new(None))
        .await;
    assert!(data.is_ok());
    let resp = Message::from_vec(data.unwrap().as_slice()).unwrap();
    assert_eq!(resp.answers().len(), 0);
}
