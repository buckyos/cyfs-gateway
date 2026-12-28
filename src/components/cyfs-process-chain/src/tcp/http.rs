use super::probe::{ProbeStatus, read_probe};
use super::stream::PrefixedStream;
use crate::block::CommandArgs;
use crate::chain::Context;
use crate::cmd::*;
use crate::collection::{CollectionValue, MemoryMapCollection};
use buckyos_kit::AsyncStream;
use clap::Command;
use httparse::{EMPTY_HEADER, Request, Status};
use std::sync::{Arc, Mutex};

/*
GET /some/path HTTP/1.1\r\n
Host: example.com\r\n
User-Agent: ...\r\n
...Other Headers...\r\n
\r\n
<Optional Body>
*/
#[derive(Debug, Clone)]
struct ProbeHeaders {
    method: String,
    version: String,
    path: String,

    // Must be present at HTTP 1.1, but maybe absent in HTTP 1.0
    host: Option<String>,
}

struct ProbeResult {
    stream: Box<dyn AsyncStream>,
    headers: Option<ProbeHeaders>,
}

struct HttpProbe;

impl HttpProbe {
    pub async fn process_stream(mut stream: Box<dyn AsyncStream>) -> Result<ProbeResult, String> {
        let (data, headers) = read_probe(&mut stream, Self::extract_headers).await?;

        let prefix_stream = PrefixedStream::new(data, stream);

        let stream = Box::new(prefix_stream) as Box<dyn AsyncStream>;
        let result = ProbeResult { stream, headers };

        Ok(result)
    }

    // Parse some necessary headers from the buffer
    fn extract_headers(buffer: &[u8]) -> ProbeStatus<ProbeHeaders> {
        let mut headers = [EMPTY_HEADER; 64];
        let mut req = Request::new(&mut headers);

        match req.parse(buffer) {
            Ok(Status::Complete(_)) => {
                let (Some(method), Some(path)) = (req.method, req.path) else {
                    return ProbeStatus::NoMatch;
                };
                let version = format!("1.{}", req.version.unwrap_or(1)); // e.g. 1.1

                let host = req
                    .headers
                    .iter()
                    .find(|h| h.name.eq_ignore_ascii_case("host"))
                    .map(|h| String::from_utf8_lossy(h.value).into_owned());

                ProbeStatus::Found(ProbeHeaders {
                    method: method.to_string(),
                    version,
                    path: path.to_string(),
                    host,
                })
            }
            Ok(Status::Partial) => ProbeStatus::Partial,
            Err(_) => ProbeStatus::NoMatch,
        }
    }
}

pub struct HttpProbeCommand {
    name: String,
    cmd: Command,
}

impl HttpProbeCommand {
    pub fn new() -> Self {
        let name = "http-probe".to_string();
        let cmd = Command::new(&name)
            .about("Probe an incoming HTTP stream to extract method, path, version, and host.")
            .after_help(
                r#"
Attempts to probe an incoming plaintext HTTP stream to extract key request line and header information.

Usage:
  http-probe

Behavior:
  - This command reads the beginning of an incoming stream to determine whether it contains a valid HTTP request.
  - A request head split across TCP segments is read to its end, up to 16 KB. If the rest does not
    arrive within 10 seconds, the request is treated as invalid.
  - If valid, it extracts the following information and updates the environment:
      $REQ.dest_host        ← Host from the `Host:` header
      $REQ.app_protocol     ← "http"
      $REQ.ext.method       ← HTTP method (e.g., GET, POST)
      $REQ.ext.path         ← Request path (e.g., /index.html)
      $REQ.ext.version      ← HTTP version string (e.g., HTTP/1.1)
      $REQ.ext.url          ← Full URL constructed from the host and path
  - Returns success(host) if parsing is successful and a host is found.
  - Returns error if the request is invalid or a Host: header is missing (required for HTTP/1.1).

Requirements:
  - The variable $REQ.incoming_stream must be present in the environment.
    It must be of type AsyncStream.

Examples:
  http-probe && match $REQ.dest_host "api.example.com" && accept
  http-probe && match $REQ.ext.path "/admin/*" && drop
"#,
            );

        Self { cmd, name }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Default for HttpProbeCommand {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl ExternalCommand for HttpProbeCommand {
    fn help(&self, name: &str, help_type: CommandHelpType) -> String {
        assert_eq!(self.cmd.get_name(), name);
        command_help(help_type, &self.cmd)
    }

    fn check(&self, args: &CommandArgs) -> Result<(), String> {
        self.cmd
            .clone()
            .try_get_matches_from(args.as_str_list())
            .map_err(|e| {
                let msg = format!("Invalid command arguments: {:?}, {}", args, e);
                error!("{}", msg);
                msg
            })?;

        Ok(())
    }

    async fn exec(
        &self,
        context: &Context,
        _args: &[CollectionValue],
        _origin_args: &CommandArgs,
    ) -> Result<CommandResult, String> {
        let ret = context.env().get("REQ", None).await?;
        if ret.is_none() {
            let msg = "No $REQ found in the environment".to_string();
            error!("{}", msg);
            return Ok(CommandResult::error_with_string(msg));
        }

        let req = ret.unwrap();
        let req = req.as_map();
        if req.is_none() {
            let msg = "$REQ is not a map".to_string();
            error!("{}", msg);
            return Ok(CommandResult::error_with_string(msg));
        }

        let req = req.unwrap();
        let stream = req.get("incoming_stream").await?;
        if stream.is_none() {
            let msg = "No incoming stream found in $REQ".to_string();
            error!("{}", msg);
            return Ok(CommandResult::error_with_string(msg));
        }

        let stream = stream.unwrap();
        let ret = stream.to_any_type();
        if ret.is_none() {
            let msg = "Incoming stream is not of type Any".to_string();
            error!("{}", msg);
            return Ok(CommandResult::error_with_string(msg));
        }

        let slot: Arc<Mutex<Option<Box<dyn AsyncStream>>>> = ret.unwrap();
        let stream = slot.lock().unwrap().take();
        if stream.is_none() {
            let msg = "Incoming stream is None".to_string();
            error!("{}", msg);
            return Ok(CommandResult::error_with_string(msg));
        }

        let stream = stream.unwrap();
        let ret = HttpProbe::process_stream(stream).await.map_err(|e| {
            let msg = format!("Failed to process stream: {}", e);
            error!("{}", msg);
            msg
        })?;

        let host;
        if let Some(headers) = ret.headers {
            info!("HTTP header found: {:?}", headers);

            let ext = match req.get("ext").await? {
                Some(CollectionValue::Map(ext)) => ext,
                _ => {
                    let ext = MemoryMapCollection::new_ref();
                    req.insert("ext", CollectionValue::Map(ext.clone()))
                        .await
                        .map_err(|e| {
                            let msg = format!("Failed to insert ext into request: {}", e);
                            error!("{}", msg);
                            msg
                        })?;
                    ext
                }
            };

            // Update the method, path, version, and host in the request
            ext.insert("method", CollectionValue::String(headers.method))
                .await
                .map_err(|e| {
                    let msg = format!("Failed to insert method into request: {}", e);
                    error!("{}", msg);
                    msg
                })?;

            ext.insert("version", CollectionValue::String(headers.version))
                .await
                .map_err(|e| {
                    let msg = format!("Failed to insert version into request: {}", e);
                    error!("{}", msg);
                    msg
                })?;

            if let Some(value) = headers.host {
                host = Some(value.clone());

                let url = format!("http://{}{}", value, headers.path);
                ext.insert("url", CollectionValue::String(url))
                    .await
                    .map_err(|e| {
                        let msg = format!("Failed to insert url into request: {}", e);
                        error!("{}", msg);
                        msg
                    })?;

                req.insert("dest_host", CollectionValue::String(value))
                    .await
                    .map_err(|e| {
                        let msg = format!("Failed to insert dest_host into request: {}", e);
                        error!("{}", msg);
                        msg
                    })?;
            } else {
                warn!("No Host header found in the request, may not be valid HTTP/1.1");
                // FIXME: Handle HTTP/1.0 or requests without Host header
                // host = Some("".to_string());
                host = None;
            }

            ext.insert("path", CollectionValue::String(headers.path))
                .await
                .map_err(|e| {
                    let msg = format!("Failed to insert path into request: {}", e);
                    error!("{}", msg);
                    msg
                })?;

            // Update the protocol to HTTPS
            req.insert("app_protocol", CollectionValue::String("http".to_string()))
                .await
                .map_err(|e| {
                    let msg = format!("Failed to insert app_protocol into request: {}", e);
                    error!("{}", msg);
                    msg
                })?;
        } else {
            info!("No valid HTTP headers found in the stream");
            host = None;
        }

        // Update the slot with the processed stream
        {
            let mut slot = slot.lock().unwrap();
            *slot = Some(ret.stream);
        }

        match host {
            Some(value) => Ok(CommandResult::success_with_string(value)),
            None => Ok(CommandResult::error()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_process_stream_request_head_split_across_reads() {
        let request = format!(
            "POST /a HTTP/1.1\r\nCookie: {}\r\nHost: buckyos.com\r\n\r\nbody",
            "c".repeat(6000)
        )
        .into_bytes();
        for split in [1, 10, 1448, 5000] {
            let (mut client, server) = tokio::io::duplex(16 * 1024);
            let probe = HttpProbe::process_stream(Box::new(server));
            let send = async {
                client.write_all(&request[..split]).await.unwrap();
                // Let the probe consume the first part on its own.
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                client.write_all(&request[split..]).await.unwrap();
                client.shutdown().await.unwrap();
            };
            let (result, ()) = tokio::join!(probe, send);
            let mut result = result.unwrap();
            let headers = result.headers.unwrap();
            assert_eq!(headers.method, "POST", "split {split}");
            assert_eq!(headers.path, "/a");
            assert_eq!(headers.host.as_deref(), Some("buckyos.com"));
            let mut replayed = Vec::new();
            result.stream.read_to_end(&mut replayed).await.unwrap();
            assert_eq!(replayed, request);
        }
    }

    #[test]
    fn test_other_protocols_do_not_wait_for_more() {
        for data in [
            [0x16, 0x03, 0x01].as_slice(),
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"SSH-2.0-OpenSSH_9.6\r\n",
        ] {
            assert!(matches!(
                HttpProbe::extract_headers(data),
                ProbeStatus::NoMatch
            ));
        }
    }
}
