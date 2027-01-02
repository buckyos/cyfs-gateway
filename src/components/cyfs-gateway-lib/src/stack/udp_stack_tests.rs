use super::{SessionKey, normalize_max_sessions};
use crate::global_process_chains::{GlobalProcessChains, GlobalProcessChainsRef};
use crate::server::DatagramServer;
use crate::{
    ConnectionManager, DatagramInfo, DefaultLimiterManager, GlobalCollectionManager,
    GlobalCollectionManagerRef, LimiterManagerRef, ProcessChainConfigs, Server, ServerManager,
    ServerManagerRef, ServerResult, Stack, StackFactory, StackProtocol, StatManager,
    StatManagerRef, TunnelManager, UdpStack, UdpStackConfig, UdpStackContext, UdpStackFactory,
    create_io_dump_stack_config, decode_io_dump_frames,
};
use buckyos_kit::init_logging;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

fn build_udp_context(
    servers: ServerManagerRef,
    tunnel_manager: TunnelManager,
    limiter_manager: LimiterManagerRef,
    stat_manager: StatManagerRef,
    global_process_chains: Option<GlobalProcessChainsRef>,
    global_collection_manager: Option<GlobalCollectionManagerRef>,
) -> Arc<UdpStackContext> {
    Arc::new(UdpStackContext::new(
        servers,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        global_process_chains,
        global_collection_manager,
        None,
    ))
}

async fn wait_dump_frames(file: &Path, min_frames: usize) -> Vec<crate::DecodedIoDumpFrame> {
    for _ in 0..50 {
        if let Ok(data) = std::fs::read(file)
            && !data.is_empty()
            && let Ok(frames) = decode_io_dump_frames(&data)
            && frames.len() >= min_frames
        {
            return frames;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("dump frames not ready");
}

async fn wait_for_sessions_to_clear(stack: &UdpStack) {
    for _ in 0..100 {
        if stack.get_session_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(stack.get_session_count(), 0);
}

#[tokio::test]
async fn test_dropped_datagrams_release_session_limit() {
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        drop;\n",
    )
    .unwrap();
    let context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        None,
        None,
    );
    let stack = UdpStack::builder()
        .id("test")
        .bind("127.0.0.1:0")
        .hook_point(chains)
        .max_sessions(1)
        .stack_context(context)
        .build()
        .await
        .unwrap();
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dest = socket.local_addr().unwrap();
    for port in [12345, 12346] {
        stack
            .inner
            .handle_datagram(
                socket.clone(),
                format!("127.0.0.1:{port}").parse().unwrap(),
                dest,
                vec![1],
                1,
            )
            .await
            .unwrap();
        assert_eq!(stack.get_session_count(), 0);
    }
}

#[tokio::test]
async fn test_empty_session_cleanup_preserves_in_use_key() {
    let context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        None,
        None,
    );
    let stack = UdpStack::builder()
        .id("test")
        .bind("127.0.0.1:0")
        .hook_point(vec![])
        .stack_context(context)
        .build()
        .await
        .unwrap();
    let retained = {
        let mut sessions = stack.inner.all_client_session.lock().unwrap();
        for port in 10000..11501 {
            sessions.insert(
                SessionKey::new(
                    format!("127.0.0.1:{port}").parse().unwrap(),
                    "127.0.0.1:20000".parse().unwrap(),
                ),
                Arc::new(tokio::sync::Mutex::new(None)),
            );
        }
        sessions.values().next().unwrap().clone()
    };
    let next = stack.inner.clear_idle_sessions(None).await;
    assert!(next.is_some());
    assert!(stack.inner.clear_idle_sessions(next).await.is_none());
    assert_eq!(stack.get_session_count(), 1);
    drop(retained);
    assert!(stack.inner.clear_idle_sessions(None).await.is_none());
    assert_eq!(stack.get_session_count(), 0);
}

#[tokio::test]
async fn test_udp_update_rejects_session_limit_change() {
    let context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        None,
        None,
    );
    let stack = UdpStack::builder()
        .id("test")
        .bind("127.0.0.1:20000")
        .hook_point(vec![])
        .stack_context(context)
        .build()
        .await
        .unwrap();
    let config: UdpStackConfig = serde_yaml_ng::from_str(
        "id: test\nprotocol: udp\nbind: 127.0.0.1:20000\nmax_sessions: 1\nhook_point: []\n",
    )
    .unwrap();
    assert!(stack.prepare_update(Arc::new(config), None).await.is_err());
    assert_eq!(stack.inner.max_sessions, normalize_max_sessions(0));
}

#[tokio::test]
async fn test_udp_stack_creation() {
    let result = UdpStack::builder().id("test").build().await;
    assert!(result.is_err());
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8930")
        .build()
        .await;
    assert!(result.is_err());
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8930")
        .build()
        .await;
    assert!(result.is_err());
    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        None,
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8930")
        .hook_point(vec![])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8930")
        .hook_point(vec![])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_udp_clear_idle_sessions_deletes_before_paginating() {
    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let stack = UdpStack::builder()
        .id("test-clear-idle")
        .bind("0.0.0.0:0")
        .hook_point(vec![])
        .session_idle_time(Duration::from_secs(1))
        .stack_context(stack_context)
        .build()
        .await
        .unwrap();

    {
        let mut sessions = stack.inner.all_client_session.lock().unwrap();
        for port in 10_000..11_501 {
            let key = super::SessionKey::new(
                format!("127.0.0.1:{port}").parse().unwrap(),
                "127.0.0.1:9000".parse().unwrap(),
            );
            sessions.insert(key, Arc::new(tokio::sync::Mutex::new(None)));
        }
    }

    assert_eq!(stack.get_session_count(), 1501);

    let next_key = stack.inner.clear_idle_sessions(None).await;

    assert!(next_key.is_some());
    assert_eq!(stack.get_session_count(), 1);

    let next_key = stack.inner.clear_idle_sessions(next_key).await;

    assert!(next_key.is_none());
    assert_eq!(stack.get_session_count(), 0);
}

#[tokio::test]
async fn test_udp_stack_forward() {
    init_logging("test", false);
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:8933";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8932")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .transparent(false)
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let udp_socket = UdpSocket::bind("127.0.0.1:8933").await.unwrap();
        let mut buf = [0; 1024];
        let (n, addr) = udp_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"test");
        let _ = udp_socket.send_to(b"recv", addr).await;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    });

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ret = udp_client.send_to(b"test", "127.0.0.1:8932").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"recv");

    assert!(stack.get_session_count() > 0);
    wait_for_sessions_to_clear(&stack).await;
}

#[tokio::test]
async fn test_udp_io_dump_forward_single_roundtrip() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:8942";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();
    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("udp_forward.dump");
    let io_dump = create_io_dump_stack_config(
        "udp_forward",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = UdpStack::builder()
        .id("udp-dump-forward")
        .bind("0.0.0.0:8941")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    tokio::spawn(async move {
        let udp_socket = UdpSocket::bind("127.0.0.1:8942").await.unwrap();
        let mut buf = [0; 1024];
        let (n, addr) = udp_socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"test");
        let _ = udp_socket.send_to(b"recv", addr).await;
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client.send_to(b"test", "127.0.0.1:8941").await.unwrap();
    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"recv");

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"test" && f.download.is_empty())
    );
    assert!(
        frames
            .iter()
            .any(|f| f.upload.is_empty() && f.download == b"recv")
    );
}
#[tokio::test]
async fn test_udp_stack_forward_err() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward udp:///127.0.0.1:8934";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stack_context = build_udp_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8931")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ret = udp_client.send_to(b"test", "127.0.0.1:8931").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let ret =
        tokio::time::timeout(Duration::from_secs(1), udp_client.recv_from(&mut buf)).await;
    assert!(ret.is_err());

    assert!(stack.get_session_count() > 0);
    wait_for_sessions_to_clear(&stack).await;
}

struct MockServer {
    id: String,
}

impl MockServer {
    fn new(id: String) -> Self {
        Self { id }
    }
}

#[async_trait::async_trait]
impl DatagramServer for MockServer {
    async fn serve_datagram(&self, buf: &[u8], _info: DatagramInfo) -> ServerResult<Vec<u8>> {
        assert_eq!(buf, b"test_server");
        Ok("datagram".as_bytes().to_vec())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_udp_stack_serve() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server mock";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let datagram_server_manager = Arc::new(ServerManager::new());
    let _ = datagram_server_manager
        .add_server(Server::Datagram(Arc::new(MockServer::new(
            "mock".to_string(),
        ))))
        .unwrap();
    let stack_context = build_udp_context(
        datagram_server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8938")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ret = udp_client.send_to(b"test_server", "127.0.0.1:8938").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"datagram");

    assert!(stack.get_session_count() > 0);
    wait_for_sessions_to_clear(&stack).await;
}

/// Answers with the request. "slow" takes a while and "fail" is an error.
#[derive(Default)]
struct SlowServer {
    running: AtomicUsize,
    most_running: AtomicUsize,
}

#[async_trait::async_trait]
impl DatagramServer for SlowServer {
    async fn serve_datagram(&self, buf: &[u8], _info: DatagramInfo) -> ServerResult<Vec<u8>> {
        let running = self.running.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_running.fetch_max(running, Ordering::SeqCst);
        if buf == b"slow" {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        self.running.fetch_sub(1, Ordering::SeqCst);
        if buf == b"fail" {
            return Err(crate::server_err!(crate::ServerErrorCode::InvalidData));
        }
        Ok(buf.to_vec())
    }

    fn id(&self) -> String {
        "slow".to_string()
    }
}

async fn start_slow_server(bind: &str, concurrency: u32) -> (UdpStack, Arc<SlowServer>) {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server slow";
        "#;
    let server = Arc::new(SlowServer::default());
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Datagram(server.clone()))
        .unwrap();
    let stack = UdpStack::builder()
        .id("test")
        .bind(bind)
        .hook_point(serde_yaml_ng::from_str(chains).unwrap())
        .concurrency(concurrency)
        .stack_context(build_udp_context(
            servers,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
            None,
        ))
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    (stack, server)
}

async fn recv_text(client: &UdpSocket) -> String {
    let mut buf = [0; 1024];
    let len = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8(buf[..len].to_vec()).unwrap()
}

#[tokio::test]
async fn test_udp_server_slow_answer_does_not_hold_back_the_next_one() {
    let (stack, _server) = start_slow_server("127.0.0.1:8945", 16).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect("127.0.0.1:8945").await.unwrap();

    // the first round opens the session, the second one finds it
    for _ in 0..2 {
        client.send(b"slow").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        client.send(b"fast").await.unwrap();
        assert_eq!(recv_text(&client).await, "fast");
        assert_eq!(recv_text(&client).await, "slow");
    }
    assert_eq!(stack.get_session_count(), 1);

    // an error ends the session and the next datagram starts a new one
    client.send(b"fail").await.unwrap();
    wait_for_sessions_to_clear(&stack).await;
    client.send(b"again").await.unwrap();
    assert_eq!(recv_text(&client).await, "again");
}

#[tokio::test]
async fn test_udp_server_concurrency_limit_covers_serving() {
    let (_stack, server) = start_slow_server("127.0.0.1:8946", 2).await;
    let mut clients = Vec::new();
    for _ in 0..5 {
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect("127.0.0.1:8946").await.unwrap();
        client.send(b"slow").await.unwrap();
        clients.push(client);
    }
    for client in &clients {
        assert_eq!(recv_text(client).await, "slow");
    }
    assert_eq!(server.most_running.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn test_udp_io_dump_server_single_roundtrip() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server mock";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let datagram_server_manager = Arc::new(ServerManager::new());
    datagram_server_manager
        .add_server(Server::Datagram(Arc::new(MockServer::new(
            "mock".to_string(),
        ))))
        .unwrap();
    let stack_context = build_udp_context(
        datagram_server_manager,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("udp_server.dump");
    let io_dump = create_io_dump_stack_config(
        "udp_server",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = UdpStack::builder()
        .id("udp-dump-server")
        .bind("0.0.0.0:8943")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_client
        .send_to(b"test_server", "127.0.0.1:8943")
        .await
        .unwrap();
    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"datagram");

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"test_server" && f.download.is_empty())
    );
    assert!(
        frames
            .iter()
            .any(|f| f.upload.is_empty() && f.download == b"datagram")
    );
}

#[tokio::test]
async fn test_udp_stack_stat_serve() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server mock";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let datagram_server_manager = Arc::new(ServerManager::new());
    let _ = datagram_server_manager
        .add_server(Server::Datagram(Arc::new(MockServer::new(
            "mock".to_string(),
        ))))
        .unwrap();
    let stack_context = build_udp_context(
        datagram_server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8939")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ret = udp_client.send_to(b"test_server", "127.0.0.1:8939").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"datagram");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 11);
    assert_eq!(test_stat.get_write_sum_size(), 8);

    assert!(stack.get_session_count() > 0);
    wait_for_sessions_to_clear(&stack).await;
}

#[tokio::test]
async fn test_udp_stack_stat_limiter_serve() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit "1B/s" "1B/s";
        return "server mock";
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let datagram_server_manager = Arc::new(ServerManager::new());
    let _ = datagram_server_manager
        .add_server(Server::Datagram(Arc::new(MockServer::new(
            "mock".to_string(),
        ))))
        .unwrap();
    let stack_context = build_udp_context(
        datagram_server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = UdpStack::builder()
        .id("test")
        .bind("0.0.0.0:8940")
        .hook_point(chains)
        .session_idle_time(Duration::from_secs(5))
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let udp_client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let start = Instant::now();
    let ret = udp_client.send_to(b"test_server", "127.0.0.1:8940").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"datagram");

    let ret = udp_client.send_to(b"test_server", "127.0.0.1:8940").await;
    assert!(ret.is_ok());

    let mut buf = [0; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), udp_client.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"datagram");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 22);
    assert_eq!(test_stat.get_write_sum_size(), 16);
    println!("{}", start.elapsed().as_millis());
    assert!(start.elapsed().as_millis() > 800);
    assert!(start.elapsed().as_millis() < 1400);

    assert!(stack.get_session_count() > 0);
    wait_for_sessions_to_clear(&stack).await;
}

#[tokio::test]
async fn test_udp_factory() {
    let server_manager = Arc::new(ServerManager::new());
    let global_process_chains = Arc::new(GlobalProcessChains::new());
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();
    let udp_factory = UdpStackFactory::new(ConnectionManager::new());

    let config = UdpStackConfig {
        id: "test".to_string(),
        protocol: StackProtocol::Udp,
        bind: "127.0.0.1:334".parse().unwrap(),
        concurrency: None,
        max_sessions: None,
        session_idle_time: None,
        hook_point: vec![],
        transparent: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
    };
    let stack_context = Arc::new(UdpStackContext::new(
        server_manager,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(global_process_chains),
        Some(collection_manager),
        None,
    ));
    let ret = udp_factory.create(Arc::new(config), stack_context).await;
    assert!(ret.is_ok());
}
