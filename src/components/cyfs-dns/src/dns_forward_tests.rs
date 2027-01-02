use crate::{DnsServerConfig, InnerDnsRecordManager, ProcessChainDnsServer};
use cyfs_gateway_lib::*;
use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// A DNS server on one UDP and TCP port. `reply` gives the datagrams to send
/// for a query; over TCP the last of them is the answer.
struct Upstream {
    addr: String,
    udp_queries: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
}

impl Upstream {
    async fn start(reply: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static) -> Self {
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let upstream = Self {
            addr: tcp.local_addr().unwrap().to_string(),
            udp_queries: Arc::new(AtomicUsize::new(0)),
            tcp_queries: Arc::new(AtomicUsize::new(0)),
        };
        let reply = Arc::new(reply);
        let (udp_reply, udp_queries) = (reply.clone(), upstream.udp_queries.clone());
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, client)) = udp.recv_from(&mut buffer).await {
                udp_queries.fetch_add(1, Ordering::SeqCst);
                for answer in udp_reply(&buffer[..len]) {
                    udp.send_to(&answer, client).await.unwrap();
                }
            }
        });
        let tcp_queries = upstream.tcp_queries.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tcp_queries.fetch_add(1, Ordering::SeqCst);
                let mut query = vec![0u8; stream.read_u16().await.unwrap() as usize];
                stream.read_exact(&mut query).await.unwrap();
                if let Some(answer) = reply(&query).pop() {
                    stream.write_u16(answer.len() as u16).await.unwrap();
                    stream.write_all(&answer).await.unwrap();
                }
            }
        });
        upstream
    }

    fn udp_queries(&self) -> usize {
        self.udp_queries.load(Ordering::SeqCst)
    }

    fn tcp_queries(&self) -> usize {
        self.tcp_queries.load(Ordering::SeqCst)
    }
}

/// An answer with one record of a type that the gateway does not know.
fn answer_to(query: &[u8], rdata_len: usize) -> Vec<u8> {
    let question = super::question_of(query);
    let mut answer = query[..12 + question.len()].to_vec();
    // QR, RD, RA and AD; one question, one answer
    answer[2..12].copy_from_slice(&[0x81, 0xa0, 0, 1, 0, 1, 0, 0, 0, 0]);
    answer.extend_from_slice(&[0xc0, 0x0c, 0xff, 0x01, 0, 1, 0, 0, 0, 77]);
    answer.extend_from_slice(&(rdata_len as u16).to_be_bytes());
    answer.extend(std::iter::repeat_n(0xab, rdata_len));
    answer
}

fn query(name: &str, edns_payload: Option<u16>) -> Vec<u8> {
    let mut message = Message::new();
    message.set_id(0x1234);
    message.set_recursion_desired(true);
    message.add_query(Query::query(
        Name::from_str(name).unwrap(),
        RecordType::Unknown(0xff01),
    ));
    if let Some(payload) = edns_payload {
        let mut edns = Edns::new();
        edns.set_max_payload(payload);
        message.set_edns(edns);
    }
    message.to_vec().unwrap()
}

async fn dns_server(chain: &str) -> ProcessChainDnsServer {
    let _ = env_logger::builder().is_test(true).try_init();
    let config = serde_json::json!({
        "id": "test",
        "type": "dns",
        "hook_point": [{"id": "main", "priority": 1, "blocks": [{"id": "main", "block": chain}]}],
    });
    let config: DnsServerConfig = serde_json::from_value(config).unwrap();
    ProcessChainDnsServer::create_server(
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
    .unwrap()
}

async fn ask_udp(server: &ProcessChainDnsServer, query: &[u8]) -> Vec<u8> {
    let info = DatagramInfo::new(Some("127.0.0.1:53000".to_string()));
    server.serve_datagram(query, info).await.unwrap()
}

async fn ask_tcp(server: &ProcessChainDnsServer, query: &[u8]) -> Vec<u8> {
    let (mut client, stream) = tokio::io::duplex(u16::MAX as usize + 2);
    client.write_u16(query.len() as u16).await.unwrap();
    client.write_all(query).await.unwrap();
    client.shutdown().await.unwrap();
    server
        .serve_connection(Box::new(stream), StreamInfo::default())
        .await
        .unwrap();
    let mut answer = vec![0u8; client.read_u16().await.unwrap() as usize];
    client.read_exact(&mut answer).await.unwrap();
    answer
}

fn rcode(answer: &[u8]) -> ResponseCode {
    Message::from_vec(answer).unwrap().response_code()
}

#[tokio::test]
async fn test_forward_returns_the_answer_unchanged() {
    let upstream = Upstream::start(|query| vec![answer_to(query, 20)]).await;
    let server = dns_server(&format!(r#"forward "udp:///{}";"#, upstream.addr)).await;
    let query = query("Example.Test.", Some(1232));

    assert_eq!(ask_udp(&server, &query).await, answer_to(&query, 20));
    assert_eq!((upstream.udp_queries(), upstream.tcp_queries()), (1, 0));

    // the same rule asks over TCP for a client that came over TCP
    assert_eq!(ask_tcp(&server, &query).await, answer_to(&query, 20));
    assert_eq!((upstream.udp_queries(), upstream.tcp_queries()), (1, 1));
}

#[tokio::test]
async fn test_forward_over_tcp_truncates_for_udp_clients() {
    let upstream = Upstream::start(|query| vec![answer_to(query, 1000)]).await;
    let server = dns_server(&format!(r#"forward "tcp:///{}";"#, upstream.addr)).await;

    let large = query("example.test.", Some(1232));
    assert_eq!(ask_udp(&server, &large).await, answer_to(&large, 1000));

    // no EDNS: 512 bytes at most
    let small = query("example.test.", None);
    let answer = Message::from_vec(&ask_udp(&server, &small).await).unwrap();
    assert!(answer.truncated());
    assert_eq!(answer.id(), 0x1234);
    assert_eq!(answer.queries().len(), 1);
    assert!(answer.answers().is_empty());
    assert_eq!(ask_tcp(&server, &small).await, answer_to(&small, 1000));
    assert_eq!(upstream.udp_queries(), 0);
}

#[tokio::test]
async fn test_forward_ignores_datagrams_that_are_not_the_answer() {
    let upstream = Upstream::start(|query| {
        let right = answer_to(query, 4);
        let mut other_id = right.clone();
        other_id[0] ^= 0xff;
        let mut other_name = right.clone();
        other_name[13] ^= 0x01;
        vec![vec![0; 5], query.to_vec(), other_id, other_name, right]
    })
    .await;
    let server = dns_server(&format!(r#"forward "udp:///{}";"#, upstream.addr)).await;
    let query = query("example.test.", None);
    assert_eq!(ask_udp(&server, &query).await, answer_to(&query, 4));
}

#[tokio::test]
async fn test_forward_group_moves_on_from_a_silent_or_closed_upstream() {
    let good = Upstream::start(|query| vec![answer_to(query, 4)]).await;
    let silent = Upstream::start(|_| vec![]).await;
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed.local_addr().unwrap().to_string();
    drop(closed);

    let query = query("example.test.", None);
    for (bad, longest) in [
        (silent.addr.as_str(), Duration::from_millis(900)),
        // a refused datagram is known at once on these systems
        #[cfg(unix)]
        (closed_addr.as_str(), Duration::from_millis(300)),
    ] {
        let server = dns_server(&format!(
            r#"
            map-create primary;
            map-add primary "udp:///{bad}" 1;
            map-create backup;
            map-add backup "udp:///{}" 1;
            forward round_robin --map $primary --backup-map $backup --next-upstream "error,timeout" --tries 2 --next-upstream-timeout 1s;
            "#,
            good.addr
        ))
        .await;
        let started = Instant::now();
        assert_eq!(ask_udp(&server, &query).await, answer_to(&query, 4));
        assert!(
            started.elapsed() < longest,
            "{bad}: {:?}",
            started.elapsed()
        );
    }
    assert_eq!(good.udp_queries(), if cfg!(unix) { 2 } else { 1 });
}

#[tokio::test]
async fn test_forward_group_without_timeout_condition_waits_for_the_first_upstream() {
    let slow = Upstream::start(|query| {
        std::thread::sleep(Duration::from_millis(600));
        vec![answer_to(query, 4)]
    })
    .await;
    let other = Upstream::start(|query| vec![answer_to(query, 8)]).await;
    let server = dns_server(&format!(
        r#"
        map-create backup;
        map-add backup "udp:///{}" 1;
        forward round_robin "udp:///{}" --backup-map $backup --next-upstream error --tries 2 --next-upstream-timeout 1s;
        "#,
        other.addr, slow.addr
    ))
    .await;
    let query = query("example.test.", None);
    assert_eq!(ask_udp(&server, &query).await, answer_to(&query, 4));
    assert_eq!(other.udp_queries(), 0);
}

#[tokio::test]
async fn test_forward_failure_is_servfail() {
    let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap().to_string();
    drop(closed);
    let query = query("example.test.", None);
    for target in [format!("tcp:///{addr}"), "nosuch:///1.1.1.1:53".to_string()] {
        let server = dns_server(&format!(r#"forward "{target}";"#)).await;
        assert_eq!(
            rcode(&ask_udp(&server, &query).await),
            ResponseCode::ServFail
        );
    }
}

#[tokio::test]
async fn test_rcode_action() {
    let query = query("example.test.", None);
    for (chain, expected) in [
        (r#"return "rcode noerror";"#, ResponseCode::NoError),
        (r#"return "rcode NXDOMAIN";"#, ResponseCode::NXDomain),
        (r#"return "rcode refused";"#, ResponseCode::Refused),
        (r#"return "rcode nosuch";"#, ResponseCode::ServFail),
        (r#"return "nosuch action";"#, ResponseCode::ServFail),
    ] {
        let server = dns_server(chain).await;
        let answer = Message::from_vec(&ask_udp(&server, &query).await).unwrap();
        assert_eq!(answer.response_code(), expected, "{chain}");
        assert_eq!(answer.id(), 0x1234);
        assert!(answer.answers().is_empty());
    }
}
