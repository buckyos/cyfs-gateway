use super::{
    TlsConnectionHandler, TlsHostConfig, TlsIdentityManagerConfig, build_identity_cert_config,
    build_tls_domain_configs, build_tls_identity_cert_config, load_certs, load_key,
    stream_idle_timeout_from_secs,
};
use crate::global_process_chains::GlobalProcessChains;
use crate::self_cert_mgr::{SelfCertConfig, SelfCertMgr, SelfCertMgrRef};
use crate::{
    ConnectionManager, DefaultLimiterManager, GlobalCollectionManager, MutComposedSpeedStat,
    ProcessChainConfigs, ProcessChainHttpServer, Server, ServerManager, ServerResult, Stack,
    StackFactory, StackManager, StackProtocol, StackStreamContext, StatManager, StreamInfo,
    StreamServer, StreamStack, TcpStack, TcpStackContext, TlsStackConfig, TlsStackFactory,
    TunnelManager, create_io_dump_stack_config, decode_io_dump_frames,
};
use crate::{
    LimiterManagerRef, ServerManagerRef, StackContext, StatManagerRef, TlsDomainConfig,
    TlsStack, TlsStackContext,
};
use buckyos_io::StatStream;
use buckyos_kit::{AsyncStream, init_logging};
use cyfs_process_chain::StreamRequest;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use name_lib::{DeviceDocument, encode_ed25519_sk_to_pk_jwk, generate_ed25519_key};
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, generate_simple_self_signed,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime,
};
use rustls::server::StoresServerSessions;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, HandshakeKind, RootCertStore, ServerConfig,
    SignatureScheme,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tempfile::tempdir;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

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

fn build_stack_context(
    servers: ServerManagerRef,
    tunnel_manager: TunnelManager,
    limiter_manager: LimiterManagerRef,
    stat_manager: StatManagerRef,
    self_cert_mgr: SelfCertMgrRef,
    global_process_chains: Option<Arc<GlobalProcessChains>>,
) -> Arc<TlsStackContext> {
    Arc::new(TlsStackContext::new(
        servers,
        tunnel_manager,
        limiter_manager,
        stat_manager,
        self_cert_mgr,
        global_process_chains,
        None,
        None,
    ))
}

#[tokio::test]
async fn test_tls_alpn_challenge_isolated_from_business_traffic() {
    use crate::stack::TlsCertResolver;
    use cyfs_acme::{ACME_TLS_ALPN_NAME, AcmeCertManager, CertManagerConfig};

    let domain = "www.buckyos.com";
    let normal_cert = generate_simple_self_signed(vec![domain.to_string()]).unwrap();
    let challenge_key = KeyPair::generate().unwrap();
    let mut challenge_params = CertificateParams::new(vec![domain.to_string()]).unwrap();
    challenge_params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(&[42; 32]));
    let challenge_cert = challenge_params.self_signed(&challenge_key).unwrap();
    let dir = tempdir().unwrap();
    let manager = AcmeCertManager::create(CertManagerConfig {
        account: Some("test@example.com".to_string()),
        keystore_path: dir.path().to_string_lossy().to_string(),
        // No hosts are registered: this test does not contact a public CA.
        acme_server: "http://127.0.0.1:0/directory".to_string(),
        ..Default::default()
    })
    .await
    .unwrap();
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Stream(Arc::new(MockServer::new(
            domain.to_string(),
        ))))
        .unwrap();
    let context = build_stack_context(
        servers,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        None,
    );
    let context = Arc::new(Arc::unwrap_or_clone(context).with_acme_manager(Some(manager)));
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  blocks:\n    - id: route\n      block: call-server www.buckyos.com;\n",
    )
    .unwrap();
    let mut handler = TlsConnectionHandler::create(
        "tls-alpn-test".to_string(),
        chains,
        vec![TlsDomainConfig {
            domain: domain.to_string(),
            certs: Some(vec![normal_cert.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                normal_cert.signing_key.serialize_der(),
            ))),
        }],
        None,
        vec![b"http/1.1".to_vec()],
        context,
        None,
        None,
        Vec::new(),
        stream_idle_timeout_from_secs(None),
    )
    .await
    .unwrap();

    // Use the unified resolver with a deterministic pending certificate
    // instead of placing an order with a public CA.
    // The normal SNI resolver rejects the required critical ACME extension,
    // so use the same ClientHello checks as the ACME manager here.
    #[derive(Debug)]
    struct PendingChallengeResolver {
        cert: Arc<rustls::sign::CertifiedKey>,
        pending: std::sync::atomic::AtomicBool,
    }
    impl rustls::server::ResolvesServerCert for PendingChallengeResolver {
        fn resolve(
            &self,
            hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            (self.pending.load(Ordering::SeqCst)
                && hello.server_name() == Some("www.buckyos.com")
                && cyfs_acme::is_tls_alpn_challenge(&hello))
            .then(|| self.cert.clone())
        }
    }
    let challenge_signing_key = rustls::crypto::ring::sign::any_supported_type(
        &PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(challenge_key.serialize_der())),
    )
    .unwrap();
    let challenge_resolver = Arc::new(PendingChallengeResolver {
        cert: Arc::new(rustls::sign::CertifiedKey::new(
            vec![challenge_cert.der().clone()],
            challenge_signing_key,
        )),
        pending: std::sync::atomic::AtomicBool::new(true),
    });
    Arc::get_mut(&mut handler.server_config)
        .unwrap()
        .cert_resolver = Arc::new(
        TlsCertResolver::new(handler.certs.clone(), None)
            .with_acme_resolver(Some(challenge_resolver.clone())),
    );
    let rebuilt = handler.rebuild_with_hook_point(vec![]).await.unwrap();
    assert!(Arc::ptr_eq(&handler.server_config, &rebuilt.server_config,));

    // Initial issuance must work before a business certificate is installed.
    let business_config = handler.server_config.clone();
    handler.server_config = TlsConnectionHandler::build_server_config(
        Arc::new(
            TlsCertResolver::new(
                Arc::new(rustls::server::ResolvesServerCertUsingSni::new()),
                None,
            )
            .with_acme_resolver(Some(challenge_resolver.clone())),
        ),
        &[b"http/1.1".to_vec()],
    )
    .unwrap();

    for (alpn, host, is_challenge, pending) in [
        (vec![ACME_TLS_ALPN_NAME.to_vec()], domain, true, true),
        (vec![b"http/1.1".to_vec()], domain, false, true),
        (
            vec![ACME_TLS_ALPN_NAME.to_vec(), b"http/1.1".to_vec()],
            domain,
            false,
            true,
        ),
        (
            vec![ACME_TLS_ALPN_NAME.to_vec()],
            "unknown.example.com",
            true,
            true,
        ),
        // Removing the challenge must not fall back to the available business certificate.
        (vec![ACME_TLS_ALPN_NAME.to_vec()], domain, true, false),
    ] {
        challenge_resolver.pending.store(pending, Ordering::SeqCst);
        if !is_challenge {
            handler.server_config = business_config.clone();
        }
        let (server_io, client_io) = tokio::io::duplex(16384);
        let request = StreamRequest::new(
            Box::new(tokio::io::duplex(1).0),
            "127.0.0.1:443".parse().unwrap(),
        );
        let context = StackStreamContext::from_request("tls-alpn-test", &request);
        let mut client_config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
        client_config.alpn_protocols = alpn;
        let connector = TlsConnector::from(Arc::new(client_config));
        let server = handler.handle_tls_stream(
            Box::new(server_io),
            context,
            MutComposedSpeedStat::new(),
            None,
        );
        let client = async {
            let result = connector
                .connect(ServerName::try_from(host).unwrap(), client_io)
                .await;
            if host != domain || !pending {
                assert!(
                    result.is_err(),
                    "an unavailable challenge must fail without a certificate fallback"
                );
                return;
            }
            let mut stream = result.unwrap();
            let conn = stream.get_ref().1;
            assert_eq!(
                conn.alpn_protocol(),
                Some(if is_challenge {
                    ACME_TLS_ALPN_NAME
                } else {
                    b"http/1.1".as_slice()
                })
            );
            assert_eq!(
                conn.peer_certificates().unwrap()[0],
                if is_challenge {
                    challenge_cert.der().clone()
                } else {
                    normal_cert.cert.der().clone()
                }
            );
            if is_challenge {
                let mut byte = [0];
                assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
            } else {
                stream.write_all(b"test").await.unwrap();
                let mut response = [0; 4];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"recv");
            }
        };
        let (server_result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server, client)
        })
        .await
        .unwrap();
        assert_eq!(server_result.is_ok(), host == domain && pending);
    }
}

#[tokio::test]
async fn test_tls_stack_creation() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let result = TlsStack::builder().build().await;
    assert!(result.is_err());
    let result = TlsStack::builder().bind("127.0.0.1:9080").build().await;
    assert!(result.is_err());
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            None,
        ))
        .build()
        .await;
    assert!(result.is_err());
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(vec![])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            None,
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(vec![])
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_tls_stack_reject() {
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

    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9080")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

    let stream = TcpStream::connect("127.0.0.1:9080").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.read(&mut [0; 1024]).await;
    assert!(ret.is_err());
}

#[tokio::test]
async fn test_tls_stack_drop() {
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

    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9081")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

    let stream = TcpStream::connect("127.0.0.1:9081").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream
        .write_all(b"GET / HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
        .await;
    assert!(result.is_ok());
    let ret = stream.read(&mut [0; 1024]).await;
    assert!(ret.is_err());
}

#[tokio::test]
async fn test_tls_stack_forward() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:9083";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let connection_manager = ConnectionManager::new();
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9091")
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let tcp_listener = TcpListener::bind("127.0.0.1:9083").await.unwrap();
        if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 4];
            tcp_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test");
            tcp_stream.write_all("recv".as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    tokio::time::sleep(Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

    {
        let stream = TcpStream::connect("127.0.0.1:9091").await.unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let mut stream = connector
            .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
            .await
            .unwrap();
        let result = stream.write_all(b"test").await;
        assert_eq!(connection_manager.get_all_connection_info().len(), 1);
        assert!(result.is_ok());
        let mut buf = [0u8; 4];
        let ret = stream.read_exact(&mut buf).await;
        assert!(ret.is_ok());
        assert_eq!(b"recv", &buf[..ret.unwrap()]);
        stream.shutdown().await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);
}

#[tokio::test]
async fn test_tls_stack_forward_err() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:19083";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let connection_manager = ConnectionManager::new();
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9093")
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

    let stream = TcpStream::connect("127.0.0.1:9093").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());
    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_err());
}

#[tokio::test]
async fn test_tls_stack_self_cert() {
    init_logging("test", false);
    let _subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let chains = r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///127.0.0.1:9088";
        "#;

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(chains).unwrap();

    let tls_self_certs_path = tempfile::env::temp_dir()
        .join("tls_self_certs")
        .to_string_lossy()
        .to_string();
    let mut self_cert_config = SelfCertConfig::default();
    self_cert_config.store_path = tls_self_certs_path.clone();
    let connection_manager = ConnectionManager::new();
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9097")
        .hook_point(chains)
        .connection_manager(connection_manager.clone())
        .add_certs(vec![TlsDomainConfig {
            domain: "*".to_string(),
            certs: None,
            key: None,
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(self_cert_config).await.unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::spawn(async move {
        let tcp_listener = TcpListener::bind("127.0.0.1:9088").await.unwrap();
        if let Ok((mut tcp_stream, _)) = tcp_listener.accept().await {
            let mut buf = [0u8; 4];
            tcp_stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"test");
            tcp_stream.write_all("recv".as_bytes()).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    tokio::time::sleep(Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();

    {
        let stream = TcpStream::connect("127.0.0.1:9097").await.unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let mut stream = connector
            .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
            .await
            .unwrap();
        let result = stream.write_all(b"test").await;
        assert_eq!(connection_manager.get_all_connection_info().len(), 1);
        assert!(result.is_ok());
        let mut buf = [0u8; 4];
        let ret = stream.read_exact(&mut buf).await;
        assert!(ret.is_ok());
        assert_eq!(b"recv", &buf[..ret.unwrap()]);
        stream.shutdown().await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    assert_eq!(connection_manager.get_all_connection_info().len(), 0);

    tokio::fs::remove_dir_all(tls_self_certs_path)
        .await
        .unwrap();
}

pub struct MockServer {
    id: String,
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

#[derive(Debug)]
struct CountingServerSessionStorage {
    inner: Arc<dyn StoresServerSessions>,
    puts: AtomicUsize,
    gets: AtomicUsize,
    takes: AtomicUsize,
}

impl CountingServerSessionStorage {
    fn new(size: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: rustls::server::ServerSessionMemoryCache::new(size),
            puts: AtomicUsize::new(0),
            gets: AtomicUsize::new(0),
            takes: AtomicUsize::new(0),
        })
    }

    fn puts(&self) -> usize {
        self.puts.load(Ordering::SeqCst)
    }

    fn takes(&self) -> usize {
        self.takes.load(Ordering::SeqCst)
    }
}

impl StoresServerSessions for CountingServerSessionStorage {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.puts.fetch_add(1, Ordering::SeqCst);
        self.inner.put(key, value)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        self.inner.get(key)
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.takes.fetch_add(1, Ordering::SeqCst);
        self.inner.take(key)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

async fn connect_tls_and_exchange(connector: &TlsConnector, addr: SocketAddr) -> HandshakeKind {
    let stream = TcpStream::connect(addr).await.unwrap();
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    let handshake_kind = stream.get_ref().1.handshake_kind().unwrap();
    stream.shutdown().await.unwrap();
    handshake_kind
}

#[tokio::test]
async fn test_tls_connection_handler_resumes_tls13_sessions() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_handle = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = upstream_listener.accept().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 4];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                stream.write_all(b"pong").await.unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    });

    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///{upstream_addr}";
        "#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let mut handler = TlsConnectionHandler::create(
        "test-tls".to_string(),
        chains,
        vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }],
        None,
        vec![b"http/1.1".to_vec()],
        stack_context,
        None,
        None,
        Vec::new(),
        stream_idle_timeout_from_secs(None),
    )
    .await
    .unwrap();
    let session_storage = CountingServerSessionStorage::new(16);
    Arc::get_mut(&mut handler.server_config)
        .unwrap()
        .session_storage = session_storage.clone();

    let handler = Arc::new(handler);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let server_handle = {
        let handler = handler.clone();
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (stream, _) = tls_listener.accept().await.unwrap();
                let local_addr = stream.local_addr().unwrap();
                let compose_stat = MutComposedSpeedStat::new();
                let stat_stream = StatStream::new_with_tracker(stream, compose_stat.clone());
                let handler = handler.clone();
                tasks.push(tokio::spawn(async move {
                    handler
                        .handle_connect(stat_stream, local_addr, compose_stat)
                        .await
                        .unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        })
    };

    let client_config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let first = connect_tls_and_exchange(&connector, tls_addr).await;
    assert!(matches!(
        first,
        HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest
    ));
    for _ in 0..50 {
        if session_storage.puts() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(session_storage.puts() > 0);

    let second = connect_tls_and_exchange(&connector, tls_addr).await;
    assert_eq!(second, HandshakeKind::Resumed);
    assert!(session_storage.takes() > 0);

    server_handle.await.unwrap();
    upstream_handle.await.unwrap();
}

// A browser lists secp384r1 among its supported groups but only sends an
// X25519 key share. The server must take that share instead of asking for a
// secp384r1 one with a HelloRetryRequest.
#[tokio::test]
async fn test_tls_handshake_takes_the_offered_x25519_share() {
    let subject_alt_names = vec!["www.buckyos.com".to_string(), "127.0.0.1".to_string()];
    let cert_key = generate_simple_self_signed(subject_alt_names).unwrap();

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_handle = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
    });

    let chains = format!(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "forward tcp:///{upstream_addr}";
        "#
    );
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(&chains).unwrap();
    let stack_context = build_stack_context(
        Arc::new(ServerManager::new()),
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let handler = TlsConnectionHandler::create(
        "test-tls-kx".to_string(),
        chains,
        vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }],
        None,
        vec![b"http/1.1".to_vec()],
        stack_context,
        None,
        None,
        Vec::new(),
        stream_idle_timeout_from_secs(None),
    )
    .await
    .unwrap();

    let handler = Arc::new(handler);
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let (stream, _) = tls_listener.accept().await.unwrap();
        let local_addr = stream.local_addr().unwrap();
        let compose_stat = MutComposedSpeedStat::new();
        let stat_stream = StatStream::new_with_tracker(stream, compose_stat.clone());
        handler
            .handle_connect(stat_stream, local_addr, compose_stat)
            .await
            .unwrap();
    });

    // rustls clients send a key share for the first group only, and list the rest.
    let mut client_provider = rustls::crypto::ring::default_provider();
    client_provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    let client_config = ClientConfig::builder_with_provider(Arc::new(client_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));

    let kind = connect_tls_and_exchange(&connector, tls_addr).await;
    assert_eq!(kind, HandshakeKind::Full);

    server_handle.await.unwrap();
    upstream_handle.await.unwrap();
}

#[tokio::test]
async fn test_tls_stack_server() {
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

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Stream(Arc::new(MockServer::new(
        "www.buckyos.com".to_string(),
    ))));
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9085")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9085").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");
}

#[tokio::test]
async fn test_stack_handoff_dv_tls_accepts_existing_stream() {
    let cert_key = generate_simple_self_signed(vec!["www.buckyos.com".to_string()]).unwrap();
    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server handoff-tls";
"#,
    )
    .unwrap();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "handoff-tls".to_string(),
        ))))
        .unwrap();
    let stack = TlsStack::builder()
        .id("target-tls")
        .bind("127.0.0.1:0")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await
        .unwrap();

    let (client_io, server_io) = tokio::io::duplex(4096);
    let (context_stream, _) = tokio::io::duplex(1);
    let mut request =
        StreamRequest::new(Box::new(context_stream), "192.0.2.10:443".parse().unwrap());
    request.source_addr = Some("198.51.100.20:50000".parse().unwrap());
    request.conn_source_addr = Some("198.51.100.20:50000".parse().unwrap());
    let context = StackStreamContext::from_request("source-tcp", &request);
    let serve = stack.serve_stream(Box::new(server_io), context);
    let client = async move {
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let mut stream = connector
            .connect(ServerName::try_from("www.buckyos.com").unwrap(), client_io)
            .await
            .unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut response = [0u8; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"recv");
    };
    let (serve_result, ()) = tokio::join!(serve, client);
    serve_result.unwrap();
}

#[tokio::test]
async fn test_stack_handoff_dv_tcp_sni_probe_to_tls() {
    let cert_key = generate_simple_self_signed(vec!["www.buckyos.com".to_string()]).unwrap();
    let source_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        call https-sni-probe || reject;
        eq ${REQ.dest_host} "www.buckyos.com" && call-stack target-tls;
        reject;
"#,
    )
    .unwrap();
    let target_chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        r#"
- id: main
  priority: 1
  blocks:
    - id: main
      block: |
        return "server handoff-tls";
"#,
    )
    .unwrap();
    let manager = StackManager::new();
    let servers = Arc::new(ServerManager::new());
    servers
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "handoff-tls".to_string(),
        ))))
        .unwrap();
    let source_context = Arc::new(
        TcpStackContext::new(
            servers.clone(),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            Some(Arc::new(GlobalProcessChains::new())),
            None,
            None,
        )
        .with_stack_manager(Arc::downgrade(&manager)),
    );
    let tls_context = build_stack_context(
        servers,
        TunnelManager::new(),
        Arc::new(DefaultLimiterManager::new()),
        StatManager::new(),
        SelfCertMgr::create(SelfCertConfig::default())
            .await
            .unwrap(),
        Some(Arc::new(GlobalProcessChains::new())),
    );
    let tls_context = Arc::new(
        tls_context
            .as_ref()
            .clone()
            .with_stack_manager(Arc::downgrade(&manager)),
    );
    let source = Arc::new(
        TcpStack::builder()
            .id("source-tcp")
            .bind("127.0.0.1:0")
            .hook_point(source_chains)
            .stack_context(source_context)
            .build()
            .await
            .unwrap(),
    );
    let target = Arc::new(
        TlsStack::builder()
            .id("target-tls")
            .bind("127.0.0.1:0")
            .hook_point(target_chains)
            .add_certs(vec![TlsDomainConfig {
                domain: "www.buckyos.com".to_string(),
                certs: Some(vec![cert_key.cert.der().clone()]),
                key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    cert_key.signing_key.serialize_der(),
                ))),
            }])
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .stack_context(tls_context)
            .build()
            .await
            .unwrap(),
    );
    manager.add_stack(source.clone()).unwrap();
    manager.add_stack(target).unwrap();

    let (client_io, source_io) = tokio::io::duplex(4096);
    let (context_stream, _) = tokio::io::duplex(1);
    let mut request =
        StreamRequest::new(Box::new(context_stream), "192.0.2.10:443".parse().unwrap());
    request.source_addr = Some("198.51.100.20:50000".parse().unwrap());
    request.conn_source_addr = Some("198.51.100.20:50000".parse().unwrap());
    let context = StackStreamContext::from_request("source-tcp", &request);
    let serve = source.serve_stream(Box::new(source_io), context);
    let client = async move {
        let config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let mut stream = connector
            .connect(ServerName::try_from("www.buckyos.com").unwrap(), client_io)
            .await
            .unwrap();
        stream.write_all(b"test").await.unwrap();
        let mut response = [0u8; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"recv");
    };
    let (serve_result, ()) = tokio::join!(serve, client);
    serve_result.unwrap();
}

#[tokio::test]
async fn test_tls_http1() {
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

    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9087")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let (signing_key, _pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let _device_config =
        DeviceDocument::new_by_jwk("test", serde_json::from_value(jwk).unwrap());

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9087").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = http::Request::builder()
        .version(http::Version::HTTP_11)
        .method("GET")
        .uri("https://www.buckyos.com/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let result = send.send_request(request).await;
    assert!(result.is_ok());
    let resp = result.unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_11);
    let header = resp.headers().get(http::header::ALT_SVC);
    assert!(header.is_some());
    assert_eq!(header.unwrap(), "h3=\":9186\"; ma=86400");
}

#[tokio::test]
async fn test_tls_http2() {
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

    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9086")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    let (signing_key, _pkcs8_bytes) = generate_ed25519_key();
    let jwk = encode_ed25519_sk_to_pk_jwk(&signing_key);
    let _device_config =
        DeviceDocument::new_by_jwk("test", serde_json::from_value(jwk).unwrap());

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9086").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let request = http::Request::builder()
        .version(http::Version::HTTP_2)
        .method("GET")
        .uri("https://www.buckyos.com/")
        .body(Full::new(Bytes::new()))
        .unwrap();

    let result = send.send_request(request).await;
    assert!(result.is_ok());
    let resp = result.unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let header = resp.headers().get(http::header::ALT_SVC);
    assert!(header.is_some());
    assert_eq!(header.unwrap(), "h3=\":9186\"; ma=86400");
}

#[tokio::test]
async fn test_tls_io_dump_raw_single_roundtrip() {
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
    let dir = tempdir().unwrap();
    let dump = dir.path().join("tls_raw.dump");
    let io_dump = create_io_dump_stack_config(
        "tls_raw",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();

    let stack = TlsStack::builder()
        .id("tls-raw")
        .bind("127.0.0.1:9093")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .io_dump(io_dump)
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
    let stream = TcpStream::connect("127.0.0.1:9093").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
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
async fn test_tls_io_dump_raw_flush_on_upload_limit() {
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
    let dir = tempdir().unwrap();
    let dump = dir.path().join("tls_raw_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "tls_raw_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("2B"),
        None,
    )
    .await
    .unwrap();

    let stack = TlsStack::builder()
        .id("tls-raw-limit")
        .bind("127.0.0.1:9095")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .io_dump(io_dump)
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
    let stream = TcpStream::connect("127.0.0.1:9095").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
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

#[tokio::test]
async fn test_tls_io_dump_http1_multi_requests_same_connection() {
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
        .h3_port(9196)
        .hook_point(chains)
        .global_process_chains(Arc::new(GlobalProcessChains::new()))
        .server_mgr(Arc::downgrade(&server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await
        .unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Http(Arc::new(http_server)));

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
        .unwrap();
    let dir = tempdir().unwrap();
    let dump = dir.path().join("tls_http.dump");
    let io_dump = create_io_dump_stack_config(
        "tls_http",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    let stack = TlsStack::builder()
        .id("tls-http")
        .bind("127.0.0.1:9094")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .io_dump(io_dump)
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
    let stream = TcpStream::connect("127.0.0.1:9094").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    for path in ["/a", "/b"] {
        let req = http::Request::builder()
            .version(http::Version::HTTP_11)
            .method("GET")
            .uri(format!("https://www.buckyos.com{path}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = send.send_request(req).await.unwrap();
        assert_eq!(resp.version(), http::Version::HTTP_11);
    }

    let frames = wait_dump_frames(&dump, 2).await;
    assert!(frames.iter().any(|f| {
        f.upload.starts_with(b"GET ")
            && f.upload.windows(2).any(|w| w == b"/a")
            && f.download.starts_with(b"HTTP/1.1")
    }));
    assert!(frames.iter().any(|f| {
        f.upload.starts_with(b"GET ")
            && f.upload.windows(2).any(|w| w == b"/b")
            && f.download.starts_with(b"HTTP/1.1")
    }));
}

#[tokio::test]
async fn test_tls_io_dump_http_flush_on_upload_limit() {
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
        .h3_port(9196)
        .hook_point(chains)
        .global_process_chains(Arc::new(GlobalProcessChains::new()))
        .server_mgr(Arc::downgrade(&server_mgr))
        .tunnel_manager(TunnelManager::new())
        .build()
        .await
        .unwrap();

    let server_manager = Arc::new(ServerManager::new());
    let _ = server_manager.add_server(Server::Http(Arc::new(http_server)));

    let chains: ProcessChainConfigs = serde_yaml_ng::from_str(
        "- id: main\n  priority: 1\n  blocks:\n    - id: main\n      block: |\n        return \"server www.buckyos.com\";\n",
    )
        .unwrap();
    let dir = tempdir().unwrap();
    let dump = dir.path().join("tls_http_limit.dump");
    let io_dump = create_io_dump_stack_config(
        "tls_http_limit",
        Some(dump.to_string_lossy().as_ref()),
        None,
        None,
        Some("4B"),
        None,
    )
    .await
    .unwrap();
    let stack = TlsStack::builder()
        .id("tls-http-limit")
        .bind("127.0.0.1:9096")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .io_dump(io_dump)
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
    let stream = TcpStream::connect("127.0.0.1:9096").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let (mut send, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .version(http::Version::HTTP_11)
        .method("GET")
        .uri("https://www.buckyos.com/a")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = send.send_request(req).await.unwrap();
    assert_eq!(resp.version(), http::Version::HTTP_11);

    let frames = wait_dump_frames(&dump, 1).await;
    assert!(
        frames
            .iter()
            .any(|f| f.upload == b"GET " && f.download.is_empty())
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_restarted_stack_gets_its_port_back() {
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind = probe.local_addr().unwrap();
    drop(probe);
    let start = |reuse_address: &'static str| async move {
        let config: TlsStackConfig = serde_yaml_ng::from_str(&format!(
            "{{id: test, protocol: tls, bind: '{bind}', hosts: [], hook_point: [], {reuse_address}}}"
        ))
        .unwrap();
        let context = build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        );
        let stack = TlsStackFactory::new(ConnectionManager::new())
            .create(Arc::new(config), context)
            .await
            .unwrap();
        stack.start().await.map(|()| stack)
    };
    let stack = start("").await.unwrap();
    assert!(start("").await.is_err(), "the port is in use");

    let _open = TcpStream::connect(bind).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(stack);
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(start("reuse_address: false").await.is_err());
    start("").await.unwrap();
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
    let factory = TlsStackFactory::new(ConnectionManager::new());

    let config = TlsStackConfig {
        id: "test".to_string(),
        protocol: StackProtocol::Tls,
        bind: "127.0.0.1:343".parse().unwrap(),
        hook_point: vec![],
        hosts: vec![],
        identity_manager: None,
        concurrency: None,
        alpn_protocols: None,
        io_dump_file: None,
        io_dump_rotate_size: None,
        io_dump_rotate_max_files: None,
        io_dump_max_upload_bytes_per_conn: None,
        io_dump_max_download_bytes_per_conn: None,
        reuse_address: None,
        trusted_upstreams: Vec::new(),
        stream_idle_timeout: None,
    };
    let stack_context: Arc<dyn StackContext> = Arc::new(TlsStackContext::new(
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
fn test_tls_stack_config_uses_identity_hosts() {
    let config: TlsStackConfig = serde_yaml_ng::from_str(
        r#"
id: tls_test
protocol: tls
bind: 127.0.0.1:443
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

    assert_eq!(
        config.hosts,
        vec![
            TlsHostConfig::Host("example.com".to_string()),
            TlsHostConfig::Host("*.example.org".to_string())
        ]
    );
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

#[tokio::test]
async fn test_tls_stack_config_loads_cert_paths() {
    let cert_key = generate_simple_self_signed(vec!["cert.example.com".to_string()]).unwrap();
    let tmp_dir = tempdir().unwrap();
    let cert_path = tmp_dir.path().join("fullchain.pem");
    let key_path = tmp_dir.path().join("leaf.key");
    fs::write(&cert_path, cert_key.cert.pem()).await.unwrap();
    fs::write(&key_path, cert_key.signing_key.serialize_pem())
        .await
        .unwrap();

    let config: TlsStackConfig = serde_yaml_ng::from_str(&format!(
        r#"
id: tls_test
protocol: tls
bind: 127.0.0.1:443
hosts:
  - example.com
  - host: cert.example.com
    cert_path: {}
    key_path: {}
hook_point: []
"#,
        cert_path.display(),
        key_path.display(),
    ))
    .unwrap();

    let identity_certs = build_tls_identity_cert_config(&config.hosts, None)
        .unwrap()
        .unwrap();
    assert_eq!(identity_certs.hosts.len(), 1);
    assert_eq!(identity_certs.hosts[0].identity, "example.com");

    let certs = build_tls_domain_configs(&config).await.unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].domain, "cert.example.com");
    assert!(certs.iter().all(|item| item.certs.is_some()));
    assert!(certs.iter().all(|item| item.key.is_some()));
}

#[tokio::test]
async fn test_tls_stack_config_rejects_relative_cert_paths() {
    let config: TlsStackConfig = serde_yaml_ng::from_str(
        r#"
id: tls_test
protocol: tls
bind: 127.0.0.1:443
hosts:
  - host: cert.example.com
    cert_path: ./fullchain.pem
    key_path: ./leaf.key
hook_point: []
"#,
    )
    .unwrap();

    let result = build_tls_domain_configs(&config).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_tls_stack_config_rejects_host_object_without_cert_paths() {
    let config: TlsStackConfig = serde_yaml_ng::from_str(
        r#"
id: tls_test
protocol: tls
bind: 127.0.0.1:443
hosts:
  - host: cert.example.com
hook_point: []
"#,
    )
    .unwrap();

    let identity_certs = build_tls_identity_cert_config(&config.hosts, None).unwrap();
    assert!(identity_certs.is_none());

    let result = build_tls_domain_configs(&config).await;
    assert!(result.is_err());
}

#[test]
fn test_tls_identity_config_normalizes_supported_hosts() {
    let tmp_dir = tempdir().unwrap();
    let public_root = tmp_dir.path().join("identity");
    let security_root = tmp_dir.path().join("security");
    let identity_manager = TlsIdentityManagerConfig {
        public_root_path: Some(public_root.to_string_lossy().to_string()),
        security_root_path: Some(security_root.to_string_lossy().to_string()),
    };

    let hosts = vec![
        "*.example.com".to_string(),
        "did:web:example.org:user:alice".to_string(),
    ];
    let config = build_identity_cert_config(&hosts, Some(&identity_manager))
        .unwrap()
        .unwrap();

    assert_eq!(config.roots.public_root, public_root);
    assert_eq!(config.roots.security_root, security_root);
    assert_eq!(config.hosts[0].identity, "*.example.com");
    assert_eq!(config.hosts[0].tls_host, "*.example.com");
    assert_eq!(config.hosts[1].identity, "did:web:example.org:user:alice");
    assert_eq!(config.hosts[1].tls_host, "example.org");
}

#[tokio::test]
async fn test_tls_stack_reports_loaded_host_certificates() {
    let tmp_dir = tempdir().unwrap();
    let identity_manager = TlsIdentityManagerConfig {
        public_root_path: Some(
            tmp_dir
                .path()
                .join("identity")
                .to_string_lossy()
                .to_string(),
        ),
        security_root_path: Some(
            tmp_dir
                .path()
                .join("security")
                .to_string_lossy()
                .to_string(),
        ),
    };
    let hosts = ["home.example.com", "*.home.example.com"].map(str::to_string);
    let identity_certs = build_identity_cert_config(&hosts, Some(&identity_manager))
        .unwrap()
        .unwrap();
    let roots = identity_certs.roots.clone();
    let install = |host: &str, names: &[&str]| {
        let issued = generate_simple_self_signed(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        cyfs_identity_cert::install_manual_certificates(
            &roots,
            &[cyfs_identity_cert::PreparedCertificate {
                host: host.to_string(),
                fullchain_pem: issued.cert.pem().into_bytes(),
                key_pem: issued.signing_key.serialize_pem().into_bytes(),
            }],
        )
        .unwrap();
    };
    install("home.example.com", &["home.example.com"]);
    let file_cert = generate_simple_self_signed(vec!["www.buckyos.com".to_string()]).unwrap();

    let stack = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:0")
        .hook_point(vec![])
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![file_cert.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                file_cert.signing_key.serialize_der(),
            ))),
        }])
        .identity_certs(Some(identity_certs))
        .stack_context(build_stack_context(
            Arc::new(ServerManager::new()),
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            StatManager::new(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            None,
        ))
        .build()
        .await
        .unwrap();

    let certificates = stack.tls_host_certificates();
    assert_eq!(
        certificates
            .iter()
            .map(|certificate| (
                certificate.host.as_str(),
                certificate.loaded.is_some(),
                certificate.manager
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                "home.example.com",
                true,
                Some(cyfs_identity_cert::CertManager::Manual)
            ),
            ("*.home.example.com", false, None),
            ("www.buckyos.com", true, None),
        ]
    );
    assert_eq!(
        certificates[0].loaded.as_ref().unwrap().dns_names,
        vec!["home.example.com"]
    );

    install("*.home.example.com", &["*.home.example.com"]);
    let identities = stack
        .handler
        .read()
        .unwrap()
        .cert_sources
        .identities
        .clone()
        .unwrap();
    identities.refresh_all();
    assert!(stack.tls_host_certificates()[1].loaded.is_some());
}

#[tokio::test]
async fn test_tls_stack_stat_server() {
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

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9185")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            stat_manager.clone(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9185").await.unwrap();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert!(test_stat.get_read_sum_size() > 350);
    assert!(test_stat.get_write_sum_size() > 880);
}

#[tokio::test]
async fn test_tls_stack_stat_limiter_server() {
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

    let stat_manager = StatManager::new();
    let server_manager = Arc::new(ServerManager::new());
    server_manager
        .add_server(Server::Stream(Arc::new(MockServer::new(
            "www.buckyos.com".to_string(),
        ))))
        .unwrap();
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9186")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            Arc::new(DefaultLimiterManager::new()),
            stat_manager.clone(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9186").await.unwrap();
    let start = std::time::Instant::now();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert!(test_stat.get_read_sum_size() > 350);
    assert!(test_stat.get_write_sum_size() > 880);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 3000);
}

#[tokio::test]
async fn test_tls_stack_stat_group_limiter_server() {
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
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9187")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            limiter_manager,
            stat_manager.clone(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9187").await.unwrap();
    let start = std::time::Instant::now();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert!(test_stat.get_read_sum_size() > 350);
    assert!(test_stat.get_write_sum_size() > 880);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

#[tokio::test]
async fn test_tls_stack_stat_group_limiter_server2() {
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
    let result = TlsStack::builder()
        .id("test")
        .bind("127.0.0.1:9188")
        .hook_point(chains)
        .add_certs(vec![TlsDomainConfig {
            domain: "www.buckyos.com".to_string(),
            certs: Some(vec![cert_key.cert.der().clone()]),
            key: Some(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                cert_key.signing_key.serialize_der(),
            ))),
        }])
        .alpn_protocols(vec![b"http/1.1".to_vec(), b"h2".to_vec(), b"h3".to_vec()])
        .stack_context(build_stack_context(
            server_manager,
            TunnelManager::new(),
            limiter_manager,
            stat_manager.clone(),
            SelfCertMgr::create(SelfCertConfig::default())
                .await
                .unwrap(),
            Some(Arc::new(GlobalProcessChains::new())),
        ))
        .build()
        .await;
    assert!(result.is_ok());
    let stack = result.unwrap();
    let result = stack.start().await;
    assert!(result.is_ok());

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;

    let config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(rustls::DEFAULT_VERSIONS)
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
    let stream = TcpStream::connect("127.0.0.1:9188").await.unwrap();
    let start = std::time::Instant::now();
    let connector = TlsConnector::from(Arc::new(config));
    let mut stream = connector
        .connect(ServerName::try_from("www.buckyos.com").unwrap(), stream)
        .await
        .unwrap();
    let result = stream.write_all(b"test").await;
    assert!(result.is_ok());

    let mut buf = [0u8; 4];
    let ret = stream.read_exact(&mut buf).await;
    assert!(ret.is_ok());
    assert_eq!(&buf, b"recv");

    let test_stat = stat_manager.get_speed_stat("test");
    assert!(test_stat.is_some());
    let test_stat = test_stat.unwrap();
    assert!(test_stat.get_read_sum_size() > 350);
    assert!(test_stat.get_write_sum_size() > 880);
    assert!(start.elapsed().as_millis() > 1800);
    assert!(start.elapsed().as_millis() < 2500);
}

fn ensure_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn build_test_chain() -> (String, String, String, CertificateDer<'static>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec!["Test Root CA".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let intermediate_key = KeyPair::generate().unwrap();
    let mut intermediate_params =
        CertificateParams::new(vec!["Test Intermediate CA".to_string()]).unwrap();
    intermediate_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_issuer = Issuer::from_params(&ca_params, &ca_key);
    let intermediate_cert = intermediate_params
        .signed_by(&intermediate_key, &ca_issuer)
        .unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_params = CertificateParams::new(vec!["sn.buckyos.ai".to_string()]).unwrap();
    let intermediate_issuer = Issuer::from_params(&intermediate_params, &intermediate_key);
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &intermediate_issuer)
        .unwrap();

    let intermediate_pem = intermediate_cert.pem();
    let leaf_pem = leaf_cert.pem();
    let leaf_key_pem = leaf_key.serialize_pem();
    let root_der = CertificateDer::from(ca_cert.clone());

    let fullchain_pem = format!("{leaf_pem}\n{intermediate_pem}");
    (fullchain_pem, leaf_pem, leaf_key_pem, root_der)
}

#[tokio::test]
async fn test_tls_fullchain_allows_client_verify() {
    ensure_crypto_provider();
    let (fullchain_pem, _leaf_pem, leaf_key_pem, root_der) = build_test_chain();
    let tmp_dir = tempdir().unwrap();
    let cert_path = tmp_dir.path().join("fullchain.pem");
    let key_path = tmp_dir.path().join("leaf.key");
    fs::write(&cert_path, fullchain_pem).await.unwrap();
    fs::write(&key_path, leaf_key_pem).await.unwrap();

    let certs = load_certs(cert_path.to_str().unwrap()).await.unwrap();
    let key = load_key(key_path.to_str().unwrap()).await.unwrap();
    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(stream).await;
    });

    let mut roots = RootCertStore::empty();
    roots.add(root_der).unwrap();
    let client_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(addr).await.unwrap();
    let result = connector
        .connect(ServerName::try_from("sn.buckyos.ai").unwrap(), stream)
        .await;
    assert!(result.is_ok());

    server_handle.await.unwrap();
}

#[tokio::test]
async fn test_tls_missing_intermediate_fails_client_verify() {
    ensure_crypto_provider();
    let (_fullchain_pem, leaf_pem, leaf_key_pem, root_der) = build_test_chain();
    let tmp_dir = tempdir().unwrap();
    let cert_path = tmp_dir.path().join("leaf.pem");
    let key_path = tmp_dir.path().join("leaf.key");
    fs::write(&cert_path, leaf_pem).await.unwrap();
    fs::write(&key_path, leaf_key_pem).await.unwrap();

    let certs = load_certs(cert_path.to_str().unwrap()).await.unwrap();
    let key = load_key(key_path.to_str().unwrap()).await.unwrap();
    let server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let server_handle = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(stream).await;
    });

    let mut roots = RootCertStore::empty();
    roots.add(root_der).unwrap();
    let client_config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let stream = TcpStream::connect(addr).await.unwrap();
    let result = connector
        .connect(ServerName::try_from("sn.buckyos.ai").unwrap(), stream)
        .await;
    assert!(result.is_err());

    server_handle.await.unwrap();
}
