use crate::{DnsServerConfig, InnerDnsRecordManager, ProcessChainDnsServer};
use cyfs_gateway_lib::*;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CAA, PTR, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::str::FromStr;
use std::sync::Arc;
use tokio::net::UdpSocket;

const RECORD_TYPES: [RecordType; 5] = [
    RecordType::A,
    RecordType::AAAA,
    RecordType::CAA,
    RecordType::PTR,
    RecordType::TXT,
];

fn record_of(record_type: RecordType) -> RData {
    match record_type {
        RecordType::A => RData::A(A::new(192, 0, 2, 1)),
        RecordType::AAAA => RData::AAAA(AAAA::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        RecordType::CAA => RData::CAA(CAA::new_issue(
            false,
            Some(Name::from_str("ca.example.org").unwrap()),
            vec![],
        )),
        RecordType::PTR => RData::PTR(PTR(Name::from_str("host.example.org.").unwrap())),
        RecordType::TXT => RData::TXT(TXT::new(vec!["hello".to_string()])),
        other => panic!("unexpected record type {other}"),
    }
}

/// A DNS server that answers each query with `code`, and with a record of the
/// asked type if `types` contains it.
async fn upstream(code: ResponseCode, types: &'static [RecordType]) -> String {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let mut buffer = [0u8; 2048];
        while let Ok((len, client)) = socket.recv_from(&mut buffer).await {
            let mut message = Message::from_vec(&buffer[..len]).unwrap();
            let question = message.queries()[0].clone();
            message
                .set_message_type(MessageType::Response)
                .set_recursion_available(true)
                .set_response_code(code);
            if types.contains(&question.query_type()) {
                let data = record_of(question.query_type());
                message.add_answer(Record::from_rdata(question.name().clone(), 60, data));
            }
            let answer = message.to_vec().unwrap();
            socket.send_to(&answer, client).await.unwrap();
        }
    });
    addr
}

fn resolve_rule(upstream: &str) -> String {
    format!(r#"call resolve ${{REQ.name}} ${{REQ.record_type}} "{upstream}" && return;"#)
}

/// Asks a DNS server with this process chain.
async fn ask(chain: &str, record_type: RecordType) -> Message {
    let config = serde_json::json!({
        "id": "test",
        "type": "dns",
        "hook_point": [{"id": "main", "priority": 1, "blocks": [{"id": "main", "block": chain}]}],
    });
    let config: DnsServerConfig = serde_json::from_value(config).unwrap();
    let server = ProcessChainDnsServer::create_server(
        config.id,
        Arc::downgrade(&Arc::new(ServerManager::new())),
        TunnelManager::new(),
        None,
        None,
        config.hook_point,
        InnerDnsRecordManager::new(),
        None,
    )
    .await
    .unwrap();

    let name = match record_type {
        RecordType::PTR => "1.2.0.192.in-addr.arpa.",
        _ => "host.example.org.",
    };
    let mut query = Message::new();
    query.add_query(Query::query(Name::from_str(name).unwrap(), record_type));
    let info = DatagramInfo::new(Some("127.0.0.1:53000".to_string()));
    let answer = server
        .serve_datagram(&query.to_vec().unwrap(), info)
        .await
        .unwrap();
    Message::from_vec(&answer).unwrap()
}

#[tokio::test]
async fn test_resolve_passes_on_what_the_upstream_says_about_the_name() {
    let found = upstream(ResponseCode::NoError, &RECORD_TYPES).await;
    for record_type in RECORD_TYPES {
        let response = ask(&resolve_rule(&found), record_type).await;
        assert_eq!(response.response_code(), ResponseCode::NoError);
        let answers: Vec<_> = response.answers().iter().map(Record::data).collect();
        assert_eq!(answers, [&record_of(record_type)]);
    }

    for (upstream, expected) in [
        (
            upstream(ResponseCode::NoError, &[]).await,
            ResponseCode::NoError,
        ),
        (
            upstream(ResponseCode::NXDomain, &[]).await,
            ResponseCode::NXDomain,
        ),
        (
            upstream(ResponseCode::ServFail, &[]).await,
            ResponseCode::ServFail,
        ),
        (
            upstream(ResponseCode::Refused, &[]).await,
            ResponseCode::ServFail,
        ),
    ] {
        for record_type in RECORD_TYPES {
            let response = ask(&resolve_rule(&upstream), record_type).await;
            assert_eq!(response.response_code(), expected, "{record_type}");
            assert!(response.answers().is_empty(), "{record_type}");
        }
    }
}

// The clock is paused: it jumps to the timeout when no answer comes.
#[tokio::test(start_paused = true)]
async fn test_resolve_from_a_dead_upstream_is_servfail() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = socket.local_addr().unwrap().to_string();
    drop(socket);
    for record_type in RECORD_TYPES {
        let response = ask(&resolve_rule(&dead), record_type).await;
        assert_eq!(response.response_code(), ResponseCode::ServFail);
        assert!(response.answers().is_empty(), "{record_type}");
    }
}

#[tokio::test]
async fn test_resolve_a_is_not_answered_by_the_aaaa_record() {
    let only_aaaa = upstream(ResponseCode::NoError, &[RecordType::AAAA]).await;
    let found = upstream(ResponseCode::NoError, &RECORD_TYPES).await;

    let response = ask(&resolve_rule(&only_aaaa), RecordType::A).await;
    assert_eq!(response.response_code(), ResponseCode::NoError);
    assert!(response.answers().is_empty());

    let chain = resolve_rule(&only_aaaa) + &resolve_rule(&found);
    let response = ask(&chain, RecordType::A).await;
    assert_eq!(response.answers().len(), 1);
}

#[tokio::test]
async fn test_resolve_without_records_goes_on_to_the_next_rule() {
    let found = upstream(ResponseCode::NoError, &RECORD_TYPES).await;
    let no_data = upstream(ResponseCode::NoError, &[]).await;
    let no_domain = upstream(ResponseCode::NXDomain, &[]).await;
    let failing = upstream(ResponseCode::ServFail, &[]).await;

    for first in [&no_data, &no_domain, &failing] {
        let chain = resolve_rule(first) + &resolve_rule(&found);
        for record_type in RECORD_TYPES {
            let response = ask(&chain, record_type).await;
            assert_eq!(response.response_code(), ResponseCode::NoError);
            assert_eq!(response.answers().len(), 1, "{record_type}");
        }

        let chain = resolve_rule(first) + r#"return "rcode refused";"#;
        let response = ask(&chain, RecordType::A).await;
        assert_eq!(response.response_code(), ResponseCode::Refused);
    }

    // the last rule that was tried decides
    for (first, last, expected) in [
        (&no_data, &no_domain, ResponseCode::NXDomain),
        (&no_domain, &no_data, ResponseCode::NoError),
        (&no_domain, &failing, ResponseCode::ServFail),
        (&failing, &no_domain, ResponseCode::NXDomain),
    ] {
        let chain = resolve_rule(first) + &resolve_rule(last);
        let response = ask(&chain, RecordType::A).await;
        assert_eq!(response.response_code(), expected);
        assert!(response.answers().is_empty());
    }
}
