use buckyos_kit::AsyncStream;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::time::Instant;

/// The most a probe reads: one TLS plaintext record with its header.
const MAX_PROBE_SIZE: usize = 5 + 16 * 1024;
/// How long the rest of a message may take after its first bytes arrived.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// What a probe makes of the bytes received so far.
pub enum ProbeStatus<T> {
    Found(T),
    /// More bytes cannot change the answer.
    NoMatch,
    /// Looks like the expected message, but it has not fully arrived.
    Partial,
}

/// Reads from the head of `stream` until `parse` can decide. One read returns
/// whatever has arrived, which is often only the first TCP segment.
///
/// Returns every byte read, for replay, and what was found. A message that is
/// still partial at end of stream, at the size limit or at the timeout counts
/// as not found. Waiting for the first bytes has no timeout.
pub async fn read_probe<T>(
    stream: &mut Box<dyn AsyncStream>,
    parse: impl Fn(&[u8]) -> ProbeStatus<T>,
) -> Result<(Vec<u8>, Option<T>), String> {
    let mut data = Vec::new();
    let mut chunk = vec![0; 4096];
    let mut deadline = None;

    loop {
        let limit = chunk.len().min(MAX_PROBE_SIZE - data.len());
        let read = stream.read(&mut chunk[..limit]);
        let read = match deadline {
            None => read.await,
            Some(deadline) => match tokio::time::timeout_at(deadline, read).await {
                Ok(read) => read,
                Err(_) => {
                    warn!("Probe timed out with {} bytes received", data.len());
                    return Ok((data, None));
                }
            },
        };
        let bytes_read = read.map_err(|e| {
            let msg = format!("Failed to read from stream: {}", e);
            error!("{}", msg);
            msg
        })?;

        if bytes_read == 0 {
            if data.is_empty() {
                let msg = "No data read from stream".to_string();
                error!("{}", msg);
                return Err(msg);
            }
            return Ok((data, None));
        }

        data.extend_from_slice(&chunk[..bytes_read]);
        match parse(&data) {
            ProbeStatus::Found(value) => return Ok((data, Some(value))),
            ProbeStatus::NoMatch => return Ok((data, None)),
            ProbeStatus::Partial if data.len() >= MAX_PROBE_SIZE => {
                warn!("Probe gave up after {} bytes", data.len());
                return Ok((data, None));
            }
            ProbeStatus::Partial => {}
        }
        deadline.get_or_insert_with(|| Instant::now() + PROBE_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn until_newline(data: &[u8]) -> ProbeStatus<usize> {
        match data.iter().position(|b| *b == b'\n') {
            Some(end) => ProbeStatus::Found(end),
            None if data.starts_with(b"x") => ProbeStatus::NoMatch,
            None => ProbeStatus::Partial,
        }
    }

    fn boxed(stream: impl AsyncStream + 'static) -> Box<dyn AsyncStream> {
        Box::new(stream)
    }

    #[tokio::test(start_paused = true)]
    async fn test_rest_of_message_is_awaited_only_until_timeout() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut server = boxed(server);
        client.write_all(b"half").await.unwrap();
        let started = Instant::now();
        let (data, found) = read_probe(&mut server, until_newline).await.unwrap();
        assert_eq!((data.as_slice(), found), (b"half".as_slice(), None));
        assert_eq!(started.elapsed(), PROBE_TIMEOUT);

        // Nothing is lost: what arrives later is still in the stream.
        client.write_all(b"rest").await.unwrap();
        let mut rest = [0; 4];
        server.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"rest");
    }

    #[tokio::test(start_paused = true)]
    async fn test_first_bytes_have_no_timeout() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut server = boxed(server);
        let probe = read_probe(&mut server, until_newline);
        let send = async {
            tokio::time::sleep(PROBE_TIMEOUT * 10).await;
            client.write_all(b"ok\n").await.unwrap();
        };
        let (result, ()) = tokio::join!(probe, send);
        assert_eq!(result.unwrap(), (b"ok\n".to_vec(), Some(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn test_no_match_does_not_wait() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b"xyz").await.unwrap();
        let started = Instant::now();
        let (data, found) = read_probe(&mut boxed(server), until_newline).await.unwrap();
        assert_eq!((data.as_slice(), found), (b"xyz".as_slice(), None));
        assert_eq!(started.elapsed(), Duration::ZERO);
    }

    #[tokio::test]
    async fn test_size_limit_and_end_of_stream() {
        let sent = vec![b'a'; MAX_PROBE_SIZE + 100];
        let mut stream = boxed(std::io::Cursor::new(sent.clone()));
        let (mut data, found) = read_probe(&mut stream, until_newline).await.unwrap();
        assert_eq!((data.len(), found), (MAX_PROBE_SIZE, None));
        stream.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, sent);

        let mut stream = boxed(std::io::Cursor::new(b"cut".to_vec()));
        let result = read_probe(&mut stream, until_newline).await.unwrap();
        assert_eq!(result, (b"cut".to_vec(), None));

        let mut stream = boxed(std::io::Cursor::new(Vec::new()));
        assert!(read_probe(&mut stream, until_newline).await.is_err());
    }
}
