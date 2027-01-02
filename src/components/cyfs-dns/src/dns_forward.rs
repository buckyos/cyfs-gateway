//! `forward` / `forward-group` of a DNS process chain: the query goes to an
//! upstream DNS server as it came and the answer goes back as it came, so every
//! record type, flag and EDNS option survives.

use std::future::Future;
use std::io::{Error, ErrorKind};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use cyfs_gateway_lib::*;
use hickory_proto::xfer::Protocol;
use log::debug;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::time::{timeout_at, Instant};
use url::Url;

const DNS_HEADER_SIZE: usize = 12;
/// Time for one client query, all upstream attempts included.
const DNS_FORWARD_TIMEOUT: Duration = Duration::from_secs(5);

/// Sends `query` to `target` and returns the answer.
///
/// `udp://` uses the transport of the client, so a client that repeats a
/// truncated query over TCP gets the full answer. Every other scheme uses its
/// own transport, stream schemes with the DNS-over-TCP length prefix.
pub(crate) async fn forward_query(
    tunnel_manager: &TunnelManager,
    query: &[u8],
    protocol: Protocol,
    target: &str,
) -> ServerResult<Vec<u8>> {
    let deadline = Instant::now() + DNS_FORWARD_TIMEOUT;
    exchange(tunnel_manager, query, protocol, target, deadline)
        .await
        .map_err(|e| forward_error(target, e))
}

/// Tries the candidates of `plan` in order. An upstream that does not answer is
/// a failed attempt: a datagram upstream has no connection that could fail.
pub(crate) async fn forward_query_group(
    tunnel_manager: &TunnelManager,
    query: &[u8],
    protocol: Protocol,
    mut plan: ForwardPlan,
) -> ServerResult<Vec<u8>> {
    apply_least_time_via_tunnel_mgr(&mut plan, tunnel_manager).await;
    let registry = ForwardFailureRegistry::global();
    let group_key = plan.failure_state_key();
    let policy = &plan.next_upstream;
    let max_attempts = policy_max_attempts(policy, plan.candidates.len());
    let deadline = Instant::now() + policy.timeout.unwrap_or(DNS_FORWARD_TIMEOUT);

    let mut last_err = None;
    for (idx, candidate) in plan.candidates.iter().take(max_attempts).enumerate() {
        // A lost datagram is silent. If a timeout leads to the next candidate,
        // this one gets an equal share of the remaining time instead of all of it.
        let attempts_left = if policy.allows(NextUpstreamCondition::Timeout) {
            max_attempts - idx
        } else {
            1
        };
        let now = Instant::now();
        let share = deadline.saturating_duration_since(now) / attempts_left as u32;
        let target = candidate.url.as_str();
        match exchange(tunnel_manager, query, protocol, target, now + share).await {
            Ok(answer) => {
                registry.record_success(&group_key, target);
                return Ok(answer);
            }
            Err(e) => {
                registry.record_failure(
                    &group_key,
                    target,
                    candidate.max_fails,
                    candidate.fail_timeout,
                );
                let cond = if e.kind() == ErrorKind::TimedOut {
                    NextUpstreamCondition::Timeout
                } else {
                    NextUpstreamCondition::Error
                };
                debug!("dns forward-group {}: {} failed: {}", group_key, target, e);
                last_err = Some(forward_error(target, e));
                if !should_continue(policy, idx, max_attempts, cond) {
                    break;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        server_err!(
            ServerErrorCode::InvalidConfig,
            "dns forward-group {} has no candidates",
            group_key
        )
    }))
}

fn forward_error(target: &str, e: Error) -> ServerError {
    server_err!(
        ServerErrorCode::DnsQueryError,
        "forward dns query to {} failed: {}",
        target,
        e
    )
}

async fn exchange(
    tunnel_manager: &TunnelManager,
    query: &[u8],
    protocol: Protocol,
    target: &str,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let mut url = Url::parse(target).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    if url.scheme() == "udp" && protocol != Protocol::Udp {
        url.set_scheme("tcp")
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "no tcp form of this url"))?;
    }
    let category = get_protocol_category(url.scheme())
        .map_err(|e| Error::new(ErrorKind::Unsupported, e.to_string()))?;
    match category {
        ProtocolCategory::Datagram => {
            exchange_datagram(tunnel_manager, query, &url, deadline).await
        }
        ProtocolCategory::Stream => exchange_stream(tunnel_manager, query, &url, deadline).await,
    }
}

async fn exchange_datagram(
    tunnel_manager: &TunnelManager,
    query: &[u8],
    url: &Url,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let mut buffer = vec![0u8; u16::MAX as usize];
    if let Some(upstream) = plain_udp_addr(url) {
        // Connected: only datagrams of this upstream count as an answer, and a
        // closed upstream port is an error at once instead of a timeout.
        let local: SocketAddr = if upstream.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(upstream).await?;
        socket.send(query).await?;
        return before(deadline, async {
            loop {
                let len = socket.recv(&mut buffer).await?;
                if is_answer_to(&buffer[..len], query) {
                    return Ok(buffer[..len].to_vec());
                }
            }
        })
        .await;
    }

    let client = tunnel_manager
        .create_datagram_client_by_url_with_timeout(url, remaining(deadline))
        .await
        .map_err(tunnel_error)?;
    before(deadline, async {
        client.send_datagram(query).await?;
        loop {
            let len = client.recv_datagram(&mut buffer).await?;
            if is_answer_to(&buffer[..len], query) {
                return Ok(buffer[..len].to_vec());
            }
        }
    })
    .await
}

async fn exchange_stream(
    tunnel_manager: &TunnelManager,
    query: &[u8],
    url: &Url,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let query_len =
        u16::try_from(query.len()).map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let mut frame = Vec::with_capacity(query.len() + 2);
    frame.extend_from_slice(&query_len.to_be_bytes());
    frame.extend_from_slice(query);

    let mut stream = tunnel_manager
        .open_stream_by_url_with_timeout(url, remaining(deadline))
        .await
        .map_err(tunnel_error)?;
    let answer = before(deadline, async {
        stream.write_all(&frame).await?;
        stream.flush().await?;
        let mut answer = vec![0u8; stream.read_u16().await? as usize];
        stream.read_exact(&mut answer).await?;
        Ok(answer)
    })
    .await?;
    if !is_answer_to(&answer, query) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "upstream sent something else than the answer to this query",
        ));
    }
    Ok(answer)
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn before<T>(
    deadline: Instant,
    work: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    timeout_at(deadline, work)
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "no answer in time"))?
}

fn tunnel_error(e: TunnelError) -> Error {
    let kind = if matches!(e, TunnelError::ConnectTimeout(_)) {
        ErrorKind::TimedOut
    } else {
        ErrorKind::Other
    };
    Error::new(kind, e.to_string())
}

/// The address in `udp:///<ip>:<port>`. None for every other form, for example
/// one that names the local address to send from.
fn plain_udp_addr(url: &Url) -> Option<SocketAddr> {
    if url.scheme() != "udp" || !url.authority().is_empty() {
        return None;
    }
    url.path().trim_start_matches('/').parse().ok()
}

/// RFC 5452: an answer carries the id and the question of the query. Some
/// servers leave the question out of error answers.
fn is_answer_to(answer: &[u8], query: &[u8]) -> bool {
    if answer.len() < DNS_HEADER_SIZE || answer[..2] != query[..2] || answer[2] & 0x80 == 0 {
        return false;
    }
    if answer[4..6] == [0, 0] {
        return true;
    }
    let question = question_of(query);
    answer
        .get(DNS_HEADER_SIZE..DNS_HEADER_SIZE + question.len())
        .is_some_and(|echo| echo.eq_ignore_ascii_case(question))
}

/// The first question of `query` in wire format. A name in a question is never
/// compressed, because nothing comes before it.
fn question_of(query: &[u8]) -> &[u8] {
    let mut end = DNS_HEADER_SIZE;
    while let Some(len) = query.get(end).filter(|len| **len != 0) {
        end += *len as usize + 1;
    }
    // the root label, type and class
    &query[DNS_HEADER_SIZE..(end + 5).min(query.len())]
}

#[cfg(test)]
#[path = "dns_forward_tests.rs"]
mod tests;
