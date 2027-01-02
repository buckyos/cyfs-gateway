use crate::global_process_chains::GlobalProcessChains;
use crate::{
    ConnectionManager, DefaultLimiterManager, GlobalCollectionManager, LimiterManagerRef,
    ProcessChainConfigs, Server, ServerManager, ServerManagerRef, ServerResult, Stack,
    StackFactory, StackManager, StackProtocol, StackStreamContext, StatManager, StatManagerRef,
    StreamInfo, StreamServer, StreamStack, TcpStack, TcpStackConfig, TcpStackContext,
    TcpStackFactory, TunnelManager, create_io_dump_stack_config, decode_io_dump_frames,
};
use buckyos_kit::AsyncStream;
use cyfs_process_chain::StreamRequest;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn build_handler_env(
    servers: ServerManagerRef,
    tunnel_manager: TunnelManager,
    limiter_manager: LimiterManagerRef,
    stat_manager: StatManagerRef,
    global_process_chains: Option<Arc<GlobalProcessChains>>,
) -> Arc<TcpStackContext> {
    Arc::new(TcpStackContext::new(
        servers,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        global_process_chains,
        None,
        None,
    ))
}

fn default_handler_env() -> Arc<TcpStackContext> {
    build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        None,
    )
}

fn handler_env_with_process_chains() -> Arc<TcpStackContext> {
    build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    )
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
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("dump frames not ready");
}

#[tokio::test]
async fn test_tcp_stack_creation() {
    let result = TcpStack::builder().build().await;
    assert!(result.is_err());
    let result = TcpStack::builder().bind("127.0.0.1:8080").build().await;
    assert!(result.is_err());
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .build()
        .await;
    assert!(result.is_err());
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .hook_point(vec![])
        .build()
        .await;
    assert!(result.is_err());
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .hook_point(vec![])
        .stack_context(default_handler_env())
        .build()
        .await;
    assert!(result.is_ok());
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .hook_point(vec![])
        .stack_context(handler_env_with_process_chains())
        .build()
        .await;
    assert!(result.is_ok());
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .hook_point(vec![])
        .connection_manager(ConnectionManager::new())
        .stack_context(handler_env_with_process_chains())
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_tcp_stack_reject() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let connection_manager = ConnectionManager::new();
    let handler_env = build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8080")
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    {
        let mut stream = TcpStream::connect("127.0.0.1:8080").await.unwrap();
        let result = stream
            .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
            .await;
        assert!(result.is_ok());
        let ret = stream.read(&mut [0; 1024]).await;
        assert!(matches!(ret, Err(_) | Ok(0)));
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_tcp_stack_drop() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let handler_env = build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = probe.local_addr().unwrap();
    drop(probe);

    let result = TcpStack::builder()
        .id("test")
        .bind(addr.to_string().as_str())
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let result = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.read(&mut [0; 1024]).await;
    assert!(matches!(ret, Err(_) | Ok(0)));
}

#[tokio::test]
async fn test_tcp_stack_forward() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        forward tcp:///127.0.0.1:8083;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let connection_manager = ConnectionManager::new();
    let handler_env = build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8082")
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let tcp_listener = TcpListener::bind("127.0.0.1:8083").await.unwrap();
        if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 4];
            tcp_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test");
            tcp_stream.write_all("recv".as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    {
        let mut stream = TcpStream::connect("127.0.0.1:8082").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(connection_manager.get_all_connection_info().len(), 1);
        let result = stream.write_all(b"test").await;
        assert!(result.is_ok());

        let mut buf = [0u8; 4];
        let ret = stream.read_exact(&mut buf).await;

        assert!(ret.is_ok());
        assert_eq!(&buf, b"recv");
        stream.shutdown().await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

async fn run_tcp_source_vars_case(
    bind: &str,
    chain_condition: &str,
    client_payload: &[u8],
    trusted_upstreams: Vec<String>,
    expected_payload: &[u8; 5],
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = listener.local_addr().unwrap().port();

    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        {chain_condition} && forward tcp:///127.0.0.1:{echo_port};
        drop;
"#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();

    let handler_env = build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let stack = TcpStack::builder()
        .id("test")
        .bind(bind)
        .hook_point(chains)
        .trusted_upstreams(trusted_upstreams)
        .stack_context(handler_env)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let mut client = TcpStream::connect(bind).await.unwrap();
    client.write_all(client_payload).await.unwrap();

    let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
        .await
        .expect("process chain did not forward: source vars not exposed as expected");
    let (mut conn, _) = accepted.unwrap();
    let mut buf = [0u8; 5];
    conn.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, expected_payload);
}

#[tokio::test]
async fn test_tcp_stack_source_vars_direct_connection() {
    // Direct connection: conn_source mirrors the effective source and no
    // real_source_* is fabricated (missing keys expand to "").
    run_tcp_source_vars_case(
        "127.0.0.1:8180",
        r#"eq ${REQ.real_source_ip} "" && eq ${REQ.conn_source_ip} "127.0.0.1" && eq ${REQ.source_ip} "127.0.0.1""#,
        b"hello",
        Vec::new(),
        b"hello",
    )
    .await;
}

#[tokio::test]
async fn test_tcp_stack_source_vars_proxy_protocol() {
    // PROXY protocol restores the origin: it becomes both the trusted
    // real_source_* and the effective source_*, while conn_source_* keeps
    // the direct hop.
    let mut payload = Vec::new();
    payload.extend_from_slice(b"PROXY TCP4 203.0.113.9 127.0.0.1 5678 80\r\n");
    payload.extend_from_slice(b"hello");
    run_tcp_source_vars_case(
        "127.0.0.1:8181",
        r#"eq ${REQ.real_source_ip} "203.0.113.9" && eq ${REQ.real_source_port} "5678" && eq ${REQ.conn_source_ip} "127.0.0.1" && eq ${REQ.source_ip} "203.0.113.9" && eq ${REQ.source_port} "5678""#,
        &payload,
        vec!["127.0.0.1/32".to_string()],
        b"hello",
    )
    .await;
}

#[tokio::test]
async fn test_tcp_stack_untrusted_proxy_header_is_not_parsed() {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"PROXY TCP4 127.0.0.1 127.0.0.1 5678 80\r\n");
    payload.extend_from_slice(b"hello");
    run_tcp_source_vars_case(
        "127.0.0.1:8182",
        r#"eq ${REQ.real_source_ip} "" && eq ${REQ.conn_source_ip} "127.0.0.1" && eq ${REQ.source_ip} "127.0.0.1""#,
        &payload,
        Vec::new(),
        b"PROXY",
    )
    .await;
}

#[tokio::test]
async fn test_tcp_stack_forward_err() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:18086";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let handler_env = build_handler_env(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8084")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8084").await.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_err());
}

pub struct MockServer {
    id: String,
}

#[tokio::test]
async fn test_stack_handoff_dv_tcp_to_tcp_without_listener() {
    let target_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat target-stat;
        return "server handoff-target";
"#,
    )
    .unwrap();
    let source_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat source-stat;
        call-stack target;
"#,
    )
    .unwrap();

    let manager = StackManager::new();
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "handoff-target".to_string(),
        ))))
        .unwrap();
    let source_stat_manager = StatManager::new();
    let target_stat_manager = StatManager::new();
    let build_context = |stat_manager| {
        Arc::new(
            TcpStackContext::new(
                servers.clone(),
                TunnelManager::new(),
                Arc::new(DefaultLimiterManager::new()),
                stat_manager,
                Some(Arc::new(GlobalProcessChains::new())),
                None,
                None,
            )
            .with_stack_manager(Arc::downgrade(&manager)),
        )
    };
    let source = Arc::new(
        TcpStack::builder()
            .id("source")
            .bind("127.0.0.1:0")
            .hook_point(source_chains)
            .stack_context(build_context(source_stat_manager.clone()))
            .build()
            .await
            .unwrap(),
    );
    let target = Arc::new(
        TcpStack::builder()
            .id("target")
            .bind("127.0.0.1:0")
            .hook_point(target_chains)
            .stack_context(build_context(target_stat_manager.clone()))
            .build()
            .await
            .unwrap(),
    );
    manager.add_stack(source.clone()).unwrap();
    manager.add_stack(target).unwrap();

    let (mut client, handed_off) = tokio::io::duplex(64);
    let (context_stream, _) = tokio::io::duplex(1);
    let mut request =
        StreamRequest::new(Box::new(context_stream), "192.0.2.10:443".parse().unwrap());
    request.source_addr = Some("198.51.100.20:50000".parse().unwrap());
    request.conn_source_addr = Some("198.51.100.20:50000".parse().unwrap());
    let context = StackStreamContext::from_request("source", &request);

    let serve = source.serve_stream(Box::new(handed_off), context);
    let client_io = async move {
        client.write_all(b"test").await.unwrap();
        let mut response = [0u8; 4];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"recv");
    };
    let (serve_result, ()) = tokio::join!(serve, client_io);
    serve_result.unwrap();

    let source_stat = source_stat_manager.get_speed_stat("source-stat").unwrap();
    let target_stat = target_stat_manager.get_speed_stat("target-stat").unwrap();
    assert_eq!(source_stat.get_read_sum_size(), 4);
    assert_eq!(source_stat.get_write_sum_size(), 4);
    assert_eq!(target_stat.get_read_sum_size(), 4);
    assert_eq!(target_stat.get_write_sum_size(), 4);
}

#[tokio::test]
async fn test_stack_handoff_does_not_restore_deleted_identity_field() {
    let target_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        eq ${REQ.source_user_id} "" && set-stat target-clean;
        !eq ${REQ.source_user_id} "" && set-stat target-leak;
        return "server handoff-target";
"#,
    )
    .unwrap();
    let source_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        delete REQ.source_user_id;
        call-stack target;
"#,
    )
    .unwrap();

    let manager = StackManager::new();
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "handoff-target".to_string(),
        ))))
        .unwrap();
    let target_stat_manager = StatManager::new();
    let build_context = |stat_manager| {
        Arc::new(
            TcpStackContext::new(
                servers.clone(),
                TunnelManager::new(),
                Arc::new(DefaultLimiterManager::new()),
                stat_manager,
                Some(Arc::new(GlobalProcessChains::new())),
                None,
                None,
            )
            .with_stack_manager(Arc::downgrade(&manager)),
        )
    };
    let source = Arc::new(
        TcpStack::builder()
            .id("source")
            .bind("127.0.0.1:0")
            .hook_point(source_chains)
            .stack_context(build_context(StatManager::new()))
            .build()
            .await
            .unwrap(),
    );
    let target = Arc::new(
        TcpStack::builder()
            .id("target")
            .bind("127.0.0.1:0")
            .hook_point(target_chains)
            .stack_context(build_context(target_stat_manager.clone()))
            .build()
            .await
            .unwrap(),
    );
    manager.add_stack(source.clone()).unwrap();
    manager.add_stack(target).unwrap();

    let (mut client, handed_off) = tokio::io::duplex(64);
    let (context_stream, _) = tokio::io::duplex(1);
    let mut request =
        StreamRequest::new(Box::new(context_stream), "192.0.2.10:443".parse().unwrap());
    request.source_addr = Some("198.51.100.20:50000".parse().unwrap());
    request.conn_source_addr = Some("198.51.100.20:50000".parse().unwrap());
    request.source_user_id = Some("alice".to_string());
    let context = StackStreamContext::from_request("source", &request);

    let serve = source.serve_stream(Box::new(handed_off), context);
    let client_io = async move {
        client.write_all(b"test").await.unwrap();
        let mut response = [0u8; 4];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"recv");
    };
    let (serve_result, ()) = tokio::join!(serve, client_io);
    serve_result.unwrap();

    assert!(
        target_stat_manager.get_speed_stat("target-clean").is_some(),
        "target stack must observe the deleted source_user_id as empty"
    );
    assert!(
        target_stat_manager.get_speed_stat("target-leak").is_none(),
        "deleted source_user_id must not be restored during handoff"
    );
}

impl MockServer {
    pub fn new(id: String) -> Self {
        Self { id }
    }
}

#[async_trait::async_trait]
impl StreamServer for MockServer {
    async fn serve_connection(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _info: StreamInfo,
    ) -> ServerResult<()> {
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"test");
        stream.write_all("recv".as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        Ok(())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_tcp_stack_server() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let handler_env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8085")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8085").await.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
}

#[tokio::test]
async fn test_tcp_stack_stat_server() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let handler_env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8086")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8086").await.unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
}

#[tokio::test]
async fn test_tcp_stack_stat_limiter_server() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit "2B/s" "2B/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let handler_env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8087")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8087").await.unwrap();
    let start = Instant::now();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_tcp_stack_stat_group_limiter_server() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stat_manager = StatManager::new();
    let mut limiter_manager = DefaultLimiterManager::new();
    let _ = limiter_manager.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(2),
        Some(2),
    );
    let limiter_manager = Arc::new(limiter_manager);
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let handler_env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        limiter_manager,
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8088")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8088").await.unwrap();
    let start = Instant::now();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_tcp_stack_stat_group_limiter_server2() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test 10KB/s 10KB/s;
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stat_manager = StatManager::new();
    let mut limiter_manager = DefaultLimiterManager::new();
    let _ = limiter_manager.new_limiter(
        "test".to_string(),
        None::<String>,
        Some(1),
        Some(2),
        Some(2),
    );
    let limiter_manager = Arc::new(limiter_manager);
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let handler_env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        limiter_manager,
        stat_manager.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let result = TcpStack::builder()
        .id("test")
        .bind("127.0.0.1:8089")
        .hook_point(chains)
        .stack_context(handler_env)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8089").await.unwrap();
    let start = Instant::now();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_tcp_io_dump_raw_single_roundtrip() {
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
        .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("tcp_raw.dump");
    let io_dump = create_io_dump_stack_config(
        "tcp_raw",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = TcpStack::builder()
        .id("tcp-raw")
        .bind("127.0.0.1:8091")
        .hook_point(chains)
        .stack_context(env)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let mut stream = TcpStream::connect("127.0.0.1:8091").await.unwrap();
    stream.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"recv");
    drop(stream);

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"test" && f.download == b"recv")
    );
}

#[tokio::test]
async fn test_tcp_io_dump_raw_flush_on_upload_limit() {
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("tcp_raw_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "tcp_raw_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("2B"),
        None,
    )
    .await
    .unwrap();
    let stack = TcpStack::builder()
        .id("tcp-raw-limit")
        .bind("127.0.0.1:8093")
        .hook_point(chains)
        .stack_context(env)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8093").await.unwrap();
    stream.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"recv");

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"te" && f.download.is_empty())
    );
}

struct MockHttpKeepAliveServer {
    id: String,
}

#[async_trait::async_trait]
impl StreamServer for MockHttpKeepAliveServer {
    async fn serve_connection(
        &self,
        mut stream: Box<dyn AsyncStream>,
        _info: StreamInfo,
    ) -> ServerResult<()> {
        for _ in 0..2 {
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
                if req.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let body = if req.windows(2).any(|w| w == b"/a") {
                b"A"
            } else {
                b"B"
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
        }
        Ok(())
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[tokio::test]
async fn test_tcp_io_dump_http1_multi_requests_same_connection() {
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
        .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
            id: "www.buckyos.com".to_string(),
        })))
        .unwrap();
    let env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("tcp_http.dump");
    let io_dump = create_io_dump_stack_config(
        "tcp_http",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = TcpStack::builder()
        .id("tcp-http")
        .bind("127.0.0.1:8092")
        .hook_point(chains)
        .stack_context(env)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8092").await.unwrap();
    stream
        .write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp_a = vec![0u8; 64];
    let n = stream.read(&mut resp_a).await.unwrap();
    assert!(n > 0);

    stream
        .write_all(b"GET /b HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp_b = vec![0u8; 64];
    let n = stream.read(&mut resp_b).await.unwrap();
    assert!(n > 0);

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(frames.iter().any(|f| {
        println!("{}", String::from_utf8_lossy(f.upload.as_slice()));
        println!("{}", String::from_utf8_lossy(f.download.as_slice()));
        f.upload.starts_with(b"GET /a HTTP/1.1") && f.download.starts_with(b"HTTP/1.1 200 OK")
    }));
    assert!(frames.iter().any(|f| {
        f.upload.starts_with(b"GET /b HTTP/1.1") && f.download.starts_with(b"HTTP/1.1 200 OK")
    }));
}

#[tokio::test]
async fn test_tcp_io_dump_http_flush_on_upload_limit() {
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
            id: "www.buckyos.com".to_string(),
        })))
        .unwrap();
    let env = build_handler_env(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("tcp_http_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "tcp_http_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("4B"),
        None,
    )
    .await
    .unwrap();
    let stack = TcpStack::builder()
        .id("tcp-http-limit")
        .bind("127.0.0.1:8094")
        .hook_point(chains)
        .stack_context(env)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let mut stream = TcpStream::connect("127.0.0.1:8094").await.unwrap();
    stream
        .write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut resp = vec![0u8; 64];
    let n = stream.read(&mut resp).await.unwrap();
    assert!(n > 0);

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"GET " && f.download.is_empty())
    );
}

// The gateway closed the connection first, so its port is left in TIME_WAIT.
#[cfg(unix)]
#[tokio::test]
async fn a_restarted_stack_gets_its_port_back() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind = probe.local_addr().unwrap();
    drop(probe);
    let start = |reuse_address: &'static str| async move {
        let config: TcpStackConfig = serde_yaml_ng::from_str(&format!(
            "{{id: test, protocol: tcp, bind: '{bind}', hook_point: [], {reuse_address}}}"
        ))
        .unwrap();
        let stack = TcpStackFactory::new(ConnectionManager::new())
            .create(Arc::new(config), handler_env_with_process_chains())
            .await
            .unwrap();
        stack.start().await.map(|()| stack)
    };
    let stack = start("").await.unwrap();
    assert!(start("").await.is_err(), "the port is in use");

    let mut closed = TcpStream::connect(bind).await.unwrap();
    assert_eq!(closed.read(&mut [0; 16]).await.unwrap(), 0);
    drop(closed);
    drop(stack);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    assert!(start("reuse_address: false").await.is_err());
    start("").await.unwrap();
}

#[tokio::test]
async fn test_factory() {
    let server_manager = Arc::new(ServerManager::new());
    let global_process_chains = Arc::new(GlobalProcessChains::new());
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();
    let tcp_factory = TcpStackFactory::new(ConnectionManager::new());
    let config = TcpStackConfig {
        id: "test".to_string(),
        protocol: StackProtocol::Tcp,
        bind: "127.0.0.1:3345".parse().unwrap(),
        transparent: None,
        concurrency: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        trusted_upstreams: Vec::new(),
        stream_idle_timeout: None,
        hook_point: vec![],
    };

    let stack_context = Arc::new(TcpStackContext::new(
        server_manager,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        Some(global_process_chains),
        Some(collection_manager),
        None,
    ));
    let ret = tcp_factory.create(Arc::new(config), stack_context).await;
    assert!(ret.is_ok());
}

#[tokio::test]
async fn rebuilt_tcp_hook_does_not_change_an_existing_fork() {
    let script = |value: &str| -> ProcessChainConfigs {
        serde_yaml_ng::from_str(&format!(
            "- id: main\n  priority: 1\n  blocks:\n    - id: run\n      block: return --from lib \"{value}\";\n"
        )).unwrap()
    };
    let first = super::TcpConnectionHandler::create(
        "forks".into(),
        script("old"),
        handler_env_with_process_chains(),
        None,
        None,
        vec!["127.0.0.1/32".into()],
        std::time::Duration::from_secs(9),
    )
    .await
    .unwrap();
    let pending = first.executor.fork();
    let second = first
        .rebuild_with_hook_point(script("new"), None)
        .await
        .unwrap();
    assert_eq!(second.stream_idle_timeout, first.stream_idle_timeout);
    assert_eq!(second.trusted_upstreams.len(), 1);
    assert_eq!(
        second
            .executor
            .fork()
            .execute_lib()
            .await
            .unwrap()
            .value_ref()
            .as_str(),
        Some("new")
    );
    assert_eq!(
        pending.execute_lib().await.unwrap().value_ref().as_str(),
        Some("old")
    );
}
