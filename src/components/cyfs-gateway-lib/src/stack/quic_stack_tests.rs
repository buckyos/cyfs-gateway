use crate::global_process_chains::{GlobalProcessChains, GlobalProcessChainsRef};
use crate::{
    ConnectionManager, DefaultLimiterManager, GlobalCollectionManager,
    GlobalCollectionManagerRef, LimiterManagerRef, ProcessChainConfigs, ProcessChainHttpServer,
    QuicDomainConfig, QuicStack, QuicStackConfig, QuicStackContext, QuicStackFactory,
    SelfCertConfig, SelfCertMgr, SelfCertMgrRef, Server, ServerManager, ServerManagerRef,
    ServerResult, Stack, StackContext, StackFactory, StackProtocol, StatManager,
    StatManagerRef, StreamInfo, StreamServer, TunnelManager, create_io_dump_stack_config,
    decode_io_dump_frames,
};
use buckyos_kit::AsyncStream;
use h3::error::{ConnectionError, StreamError};
use quinn::Endpoint;
use quinn::crypto::rustls::QuicClientConfig;
use rcgen::generate_simple_self_signed;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn build_quic_context(
    servers: ServerManagerRef,
    tunnel_manager: TunnelManager,
    limiter_manager: LimiterManagerRef,
    stat_manager: StatManagerRef,
    self_cert_mgr: SelfCertMgrRef,
    global_process_chains: Option<GlobalProcessChainsRef>,
    global_collection_manager: Option<GlobalCollectionManagerRef>,
) -> Arc<QuicStackContext> {
    Arc::new(QuicStackContext::new(
        servers,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        self_cert_mgr,
        global_process_chains,
        global_collection_manager,
        None,
    ))
}

async fn wait_dump_frames(
    file: &std::path::Path,
    min_frames: usize,
) -> Vec<crate::DecodedIoDumpFrame> {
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

#[tokio::test]
async fn test_quic_stack_creation() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let result = QuicStack::builder().build().await;
    assert!(result.is_err());
    let result = QuicStack::builder().bind("127.0.0.1:9080").build().await;
    assert!(result.is_err());
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .build()
        .await;
    assert!(result.is_err());
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(vec![])
        .build()
        .await;
    assert!(result.is_err());
    let servers = Arc::new(ServerManager::new());
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let self_cert_mgr = SelfCertMgr::create(SelfCertConfig::default())
        .await
        .unwrap();
    let stack_context = build_quic_context(
        servers.clone(),
        tunnel_manager.clone(),
        limiter_manager.clone(),
        stat_manager.clone(),
        self_cert_mgr.clone(),
        None,
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(vec![])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack_context = build_quic_context(
        servers.clone(),
        tunnel_manager.clone(),
        limiter_manager.clone(),
        stat_manager.clone(),
        self_cert_mgr.clone(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(vec![])
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_quic_update_shares_stream_limit() {
    let context = build_quic_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        None,
        None,
    );
    let stack = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:20001")
        .hook_point(vec![])
        .concurrency(1)
        .stack_context(context)
        .build()
        .await
        .unwrap();
    let old_handler = stack.inner.handler.read().unwrap().clone();
    let permit = old_handler
        .stream_semaphore
        .clone()
        .acquire_owned()
        .await
        .unwrap();
    let config: QuicStackConfig = serde_yaml_ng::from_str(
        "id: test\nprotocol: quic\nbind: 127.0.0.1:20001\nconcurrency: 1\nhook_point: []\n",
    )
    .unwrap();
    stack.prepare_update(Arc::new(config), None).await.unwrap();
    stack.commit_update().await;
    let new_handler = stack.inner.handler.read().unwrap().clone();
    assert!(Arc::ptr_eq(
        &old_handler.stream_semaphore,
        &new_handler.stream_semaphore
    ));
    assert!(new_handler.stream_semaphore.try_acquire().is_err());
    drop(permit);
    assert!(new_handler.stream_semaphore.try_acquire().is_ok());
}

#[tokio::test]
async fn test_idle_quic_connection_does_not_hold_stream_permit() {
    struct BarrierServer(Arc<tokio::sync::Barrier>);

    #[async_trait::async_trait]
    impl StreamServer for BarrierServer {
        async fn serve_connection(
            &self,
            mut stream: Box<dyn AsyncStream>,
            _info: StreamInfo,
        ) -> ServerResult<()> {
            let mut request = [0u8; 1];
            stream.read_exact(&mut request).await.unwrap();
            self.0.wait().await;
            stream.write_all(&request).await.unwrap();
            Ok(())
        }

        fn id(&self) -> String {
            "barrier".to_string()
        }
    }

    let cert_key = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Stream(Arc::new(BarrierServer(Arc::new(
            tokio::sync::Barrier::new(2),
        )))))
        .unwrap();
    let context = build_quic_context(
        servers,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        None,
        None,
    );
    let reserved = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bind = reserved.local_addr().unwrap();
    drop(reserved);
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server barrier\";\n",
    )
    .unwrap();
    let stack = QuicStack::builder()
        .id("test")
        .bind(&bind.to_string())
        .hook_point(chains)
        .concurrency(2)
        .add_certs(vec![QuicDomainConfig {
            domain: "localhost".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(context)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let mut endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(config).unwrap(),
    )));
    let idle = endpoint.connect(bind, "localhost").unwrap().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let active = endpoint.connect(bind, "localhost").unwrap().await.unwrap();
    let (mut send1, mut recv1) = active.open_bi().await.unwrap();
    let (mut send2, mut recv2) = active.open_bi().await.unwrap();
    send1.write_all(b"a").await.unwrap();
    send2.write_all(b"b").await.unwrap();
    let mut response1 = [0u8; 1];
    let mut response2 = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), async {
        tokio::try_join!(
            recv1.read_exact(&mut response1),
            recv2.read_exact(&mut response2)
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(response1, *b"a");
    assert_eq!(response2, *b"b");
    drop(idle);
}

#[tokio::test]
async fn test_quic_stack_reject() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stack_context = build_quic_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9180")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9180".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = recv.read(&mut [0; 1024]).await;
    assert!(ret.is_err());
}

#[tokio::test]
async fn test_quic_stack_drop() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let stack_context = build_quic_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9181")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9181".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = recv.read(&mut [0; 1024]).await;
    assert!(ret.is_err());
}

#[tokio::test]
async fn test_quic_stack_self_cert() {
    let _subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        drop;
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tls_self_certs_path = tempfile::env::temp_dir()
        .join("quic_self_certs")
        .to_string_lossy()
        .to_string();
    let mut self_cert_config = SelfCertConfig::default();
    self_cert_config.store_path = tls_self_certs_path.clone();

    let stack_context = build_quic_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(self_cert_config).await.unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9193")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "*".to_string(),
            certs: None,
            key: None,
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());
    tokio::time::sleep(Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9193".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = recv.read(&mut [0; 1024]).await;
    assert!(ret.is_err());

    tokio::fs::remove_dir_all(tls_self_certs_path)
        .await
        .unwrap();
}

pub struct MockServer {
    id: String,
}

impl MockServer {
    pub fn new(id: String) -> Self {
        MockServer { id }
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
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer,
        _intermediates: &[CertificateDer],
        _server_name: &ServerName,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
        ]
    }
}

#[tokio::test]
async fn test_quic_stack_server() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Stream(Arc::new(MockServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9185")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9185".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");

    let ret = endpoint
        .connect("127.0.0.1:9185".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
}

#[tokio::test]
async fn test_http3_server() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        reject;
        "#;
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let server_mgr = Arc::new(ServerManager::new());
    let http_server = ProcessChainHttpServer::builder()
        .id("www.buckyos.com")
        .version("HTTP/3")
        .h3_port(9186)
        .hook_point(chains)
        .global_process_chains(Arc::new(GlobalProcessChains::new()))
        .server_mgr(Arc::downgrade(&server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await
        .unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Http(Arc::new(http_server)));

    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9186")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9186".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let quinn_conn = h3_quinn::Connection::new(ret);
    let (mut driver, mut send_request) = h3::client::new(quinn_conn).await.unwrap();
    let drive = async move {
        return Err::<(), ConnectionError>(
            std::future::poll_fn(|cx| driver.poll_close(cx)).await,
        );
    };

    let request = async move {
        let req = http::Request::builder()
            .uri("https://www.buckyos.com/")
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(req).await?;

        stream.finish().await?;
        let resp = stream.recv_response().await?;

        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(resp.version(), http::Version::HTTP_3);

        Ok::<_, StreamError>(())
    };

    let (req_res, _drive_res) = tokio::join!(request, drive);

    assert!(req_res.is_ok());

    let ret = endpoint
        .connect("127.0.0.1:9186".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let quinn_conn = h3_quinn::Connection::new(ret);
    let (mut driver, mut send_request) = h3::client::new(quinn_conn).await.unwrap();
    let drive = async move {
        return Err::<(), ConnectionError>(
            std::future::poll_fn(|cx| driver.poll_close(cx)).await,
        );
    };

    let request = async move {
        let req = http::Request::builder()
            .uri("https://www.buckyos.com/")
            .body(())
            .unwrap();
        let mut stream = send_request.send_request(req).await?;

        stream.finish().await?;
        let resp = stream.recv_response().await?;

        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
        assert_eq!(resp.version(), http::Version::HTTP_3);

        Ok::<_, StreamError>(())
    };

    let (req_res, _drive_res) = tokio::join!(request, drive);

    assert!(req_res.is_ok());
}

#[tokio::test]
async fn test_quic_io_dump_raw_single_roundtrip() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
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
    let ctx = build_quic_context(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("quic_raw.dump");
    let io_dump = create_io_dump_stack_config(
        "quic_raw",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = QuicStack::builder()
        .id("quic-raw")
        .bind("127.0.0.1:9197")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(ctx)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect("127.0.0.1:9197".parse().unwrap(), "www.buckyos.com")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    recv.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"recv");
    send.finish().unwrap();
    drop(send);
    drop(recv);
    conn.close(0u32.into(), b"done");

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"test" && f.download == b"recv")
    );
}

#[tokio::test]
async fn test_quic_io_dump_raw_flush_on_upload_limit() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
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
    let ctx = build_quic_context(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("quic_raw_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "quic_raw_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("2B"),
        None,
    )
    .await
    .unwrap();
    let stack = QuicStack::builder()
        .id("quic-raw-limit")
        .bind("127.0.0.1:9199")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(ctx)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect("127.0.0.1:9199".parse().unwrap(), "www.buckyos.com")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"test").await.unwrap();
    let mut buf = [0u8; 4];
    recv.read_exact(&mut buf).await.unwrap();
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
async fn test_quic_io_dump_http_multi_requests_same_connection() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
        id: "www.buckyos.com".to_string(),
    })));

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let ctx = build_quic_context(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("quic_http.dump");
    let io_dump = create_io_dump_stack_config(
        "quic_http",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = QuicStack::builder()
        .id("quic-http")
        .bind("127.0.0.1:9198")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(ctx)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect("127.0.0.1:9198".parse().unwrap(), "www.buckyos.com")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let n = recv.read(&mut tmp).await.unwrap();
    assert!(matches!(n, Some(v) if v > 0));
    send.write_all(b"GET /b HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let n = recv.read(&mut tmp).await.unwrap();
    assert!(matches!(n, Some(v) if v > 0));

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload.starts_with(b"GET /a HTTP/1.1")
                && f.download.starts_with(b"HTTP/1.1 200 OK"))
    );
    assert!(
        frames
            .iter()
            .any(|f| f.upload.starts_with(b"GET /b HTTP/1.1")
                && f.download.starts_with(b"HTTP/1.1 200 OK"))
    );
}

#[tokio::test]
async fn test_quic_io_dump_http_flush_on_upload_limit() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Stream(Arc::new(MockHttpKeepAliveServer {
        id: "www.buckyos.com".to_string(),
    })));

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
    .unwrap();
    let ctx = build_quic_context(
        server_manager,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let dir = tempfile::tempdir().unwrap();
    let dump = dir.path().join("quic_http_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "quic_http_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("4B"),
        None,
    )
    .await
    .unwrap();
    let stack = QuicStack::builder()
        .id("quic-http-limit")
        .bind("127.0.0.1:9200")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(ctx)
        .io_dump(io_dump)
        .build()
        .await
        .unwrap();
    stack.start().await.unwrap();

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let conn = endpoint
        .connect("127.0.0.1:9200".parse().unwrap(), "www.buckyos.com")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"GET /a HTTP/1.1\r\nHost: www.buckyos.com\r\n\r\n")
        .await
        .unwrap();
    let mut tmp = [0u8; 64];
    let n = recv.read(&mut tmp).await.unwrap();
    assert!(matches!(n, Some(v) if v > 0));

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"GET " && f.download.is_empty())
    );
}

#[tokio::test]
async fn test_quic_server_forward() {
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:9183";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let server_manager = Arc::new(ServerManager::new());
    let tunnel_manager = TunnelManager::new();
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9188")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let tcp_listener = TcpListener::bind("127.0.0.1:9183").await.unwrap();
        if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 4];
            tcp_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test");
            tcp_stream.write_all("recv".as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9188".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
}

#[tokio::test]
async fn test_quic_stack_stat_server() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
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

    let tunnel_manager = TunnelManager::new();

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        stat_manager.clone(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9189")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9189".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);

    let ret = endpoint
        .connect("127.0.0.1:9189".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    assert_eq!(test_stat.get_read_sum_size(), 8);
    assert_eq!(test_stat.get_write_sum_size(), 8);
}

#[tokio::test]
async fn test_quic_stack_stat_limit_server() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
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

    let tunnel_manager = TunnelManager::new();

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        Arc::new(DefaultLimiterManager::new()),
        stat_manager.clone(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9190")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9190".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let start = Instant::now();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    ret.unwrap();
    // assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);

    let ret = endpoint
        .connect("127.0.0.1:9190".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    assert_eq!(test_stat.get_read_sum_size(), 8);
    assert_eq!(test_stat.get_write_sum_size(), 8);
    assert!(start.elapsed().as_millis() > 3800);
    assert!(start.elapsed().as_millis() < 4500);
}

#[tokio::test]
async fn test_quic_stack_stat_group_limit_server() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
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

    let tunnel_manager = TunnelManager::new();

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
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager.clone(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9191")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9191".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let start = Instant::now();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    ret.unwrap();
    // assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);

    let ret = endpoint
        .connect("127.0.0.1:9191".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    assert_eq!(test_stat.get_read_sum_size(), 8);
    assert_eq!(test_stat.get_write_sum_size(), 8);
    assert!(start.elapsed().as_millis() > 3800);
    assert!(start.elapsed().as_millis() < 4500);
}

#[tokio::test]
async fn test_quic_stack_stat_group_limit_server2() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        set-stat test;
        set-limit test "10KB/s" "10KB/s";
        return "server www.buckyos.com";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tunnel_manager = TunnelManager::new();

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
    let stack_context = build_quic_context(
        server_manager.clone(),
        tunnel_manager,
        limiter_manager,
        stat_manager.clone(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
        None,
    );
    let result = QuicStack::builder()
        .id("test")
        .bind("127.0.0.1:9192")
        .hook_point(chains)
        .add_certs(vec![QuicDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(stack_context)
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    config.enable_early_data = true;
    // config.alpn_protocols = vec![b"h3".to_vec()];
    let client_config =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config).unwrap()));
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client_config);
    let ret = endpoint
        .connect("127.0.0.1:9192".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let start = Instant::now();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    ret.unwrap();
    // assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert_eq!(test_stat.get_read_sum_size(), 4);
    assert_eq!(test_stat.get_write_sum_size(), 4);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);

    let ret = endpoint
        .connect("127.0.0.1:9192".parse().unwrap(), "www.buckyos.com")
        .unwrap();
    let ret = ret.await.unwrap();
    let (mut send, mut recv) = ret.open_bi().await.unwrap();
    let result = send.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = recv.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
    assert_eq!(test_stat.get_read_sum_size(), 8);
    assert_eq!(test_stat.get_write_sum_size(), 8);
    assert!(start.elapsed().as_millis() > 3800);
    assert!(start.elapsed().as_millis() < 4500);
}

#[tokio::test]
async fn test_factory() {
    let self_cert_mgr = SelfCertMgr::create(SelfCertConfig::default())
        .await
        .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    let global_process_chains = Arc::new(GlobalProcessChains::new());
    let tunnel_manager = TunnelManager::new();
    let limiter_manager = Arc::new(DefaultLimiterManager::new());
    let stat_manager = StatManager::new();
    let collection_manager = GlobalCollectionManager::create(vec![]).await.unwrap();

    let factory = QuicStackFactory::new(ConnectionManager::new());

    let config = QuicStackConfig {
        id: "test".to_string(),
        protocol: StackProtocol::Quic,
        bind: "127.0.0.1:3345".parse().unwrap(),
        concurrency: None,
        hook_point: vec![],
        hosts: vec![],
        identity_manager: None,
        certs: vec![],
        alpn_protocols: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        stream_idle_timeout: None,
        connect_timeout: None,
    };
    let stack_context: Arc<dyn StackContext> = Arc::new(QuicStackContext::new(
        server_manager,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        self_cert_mgr,
        Some(global_process_chains),
        Some(collection_manager),
        None,
    ));
    let ret = factory.create(Arc::new(config), stack_context).await;
    assert!(ret.is_ok());
}

#[test]
fn test_quic_stack_config_uses_identity_hosts() {
    let config: QuicStackConfig = serde_yaml_ng::from_str(
        r#"
id: quic_test
protocol: quic
bind: 127.0.0.1:4433
hosts:
  - example.com
  - "*.example.org"
identity_manager:
  public_root_path: /tmp/identity
  security_root_path: /tmp/security
hook_point: []
"#,
    )
    .unwrap();

    assert_eq!(config.hosts, vec!["example.com", "*.example.org"]);
    assert!(config.certs.is_empty());
    let identity_manager = config.identity_manager.unwrap();
    assert_eq!(
        identity_manager.public_root_path.as_deref(),
        Some("/tmp/identity")
    );
    assert_eq!(
        identity_manager.security_root_path.as_deref(),
        Some("/tmp/security")
    );
}
