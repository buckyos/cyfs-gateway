use crate::forward::ForwardPlan;
use crate::global_process_chains::{
    GlobalProcessChainsRef, create_process_chain_executor, execute_stream_chain,
};
use crate::self_cert_mgr::SelfCertMgrRef;
use crate::stack::limiter::Limiter;
use crate::stack::tls_cert_resolver::{
    IdentityCertResolver, ResolvesServerCertUsingSni, TlsHostCertificate, TlsIdentityCertConfig,
    TlsIdentityHost, accept_tls_stream,
};
use crate::stack::{
    StackManagerWeakRef, StackStreamContext, StreamStack, TlsCertResolver, get_limit_info,
    get_source_addr_from_req_env, parse_proxy_protocol_trusted_upstreams,
    probe_proxy_protocol_stream_from_trusted_upstream, stream_forward, stream_forward_group,
    stream_idle_timeout_from_secs,
};
use crate::{
    ConnectionInfo, ConnectionManagerRef, DumpStream, GlobalCollectionManagerRef,
    HandleConnectionController, IoDumpStackConfig, ProcessChainExternalsRef, LimiterManagerRef,
    MutComposedSpeedStat, MutComposedSpeedStatRef, ProcessChainConfigs, Server, ServerManagerRef,
    Stack, StackConfig, StackContext, StackErrorCode, StackProtocol, StackResult, StatManagerRef,
    TrustedUpstreamMatcher, TunnelManager, create_io_dump_stack_config, get_external_commands,
    get_stat_info, hyper_serve_http, into_stack_err, stack_err,
};
use buckyos_io::{LimitStream, StatStream};
use cyfs_acme::AcmeCertManagerRef;
use cyfs_process_chain::{CollectionValue, CommandControl, ProcessChainLibExecutor, StreamRequest};
use name_client::IdentityRoots;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
pub use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, IntoRawSocket};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const DEFAULT_IDENTITY_CERT_REFRESH_INTERVAL_SECS: u64 = 60;
const DEFAULT_TLS_CONCURRENCY: u32 = 0;

pub async fn load_certs(path: &str) -> StackResult<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(into_stack_err!(
            StackErrorCode::InvalidTlsCert,
            "failed to parse certificate, file:{}",
            path
        ))?
        .filter(|item| item.is_ok())
        .map(|item| item.unwrap())
        .collect();
    Ok(certs)
}

pub async fn load_key(path: &str) -> StackResult<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(into_stack_err!(
        StackErrorCode::InvalidTlsKey,
        "failed to parse private key, file:{}",
        path
    ))
}
pub async fn create_server_config(
    cert_path: &str,
    key_path: &str,
) -> StackResult<Arc<ServerConfig>> {
    let certs = load_certs(cert_path).await?;
    let key = load_key(key_path).await?;
    Ok(Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| stack_err!(StackErrorCode::InvalidTlsCert, "{}", e))?,
    ))
}

#[derive(Clone)]
pub struct TlsStackContext {
    pub servers: ServerManagerRef,
    pub tunnel_manager: TunnelManager,
    pub limiter_manager: LimiterManagerRef,
    pub stat_manager: StatManagerRef,
    pub self_cert_mgr: SelfCertMgrRef,
    pub global_process_chains: Option<GlobalProcessChainsRef>,
    pub global_collection_manager: Option<GlobalCollectionManagerRef>,
    /// Shared command registry. The field name is retained for existing struct literals.
    pub js_externals: Option<ProcessChainExternalsRef>,
    pub stack_manager: StackManagerWeakRef,
    /// Supplies pending challenges to the unified TLS certificate resolver.
    pub acme_manager: Option<AcmeCertManagerRef>,
}

impl TlsStackContext {
    pub fn externals(&self) -> &Option<ProcessChainExternalsRef> {
        &self.js_externals
    }

    pub fn new(
        servers: ServerManagerRef,
        tunnel_manager: TunnelManager,
        limiter_manager: LimiterManagerRef,
        stat_manager: StatManagerRef,
        self_cert_mgr: SelfCertMgrRef,
        global_process_chains: Option<GlobalProcessChainsRef>,
        global_collection_manager: Option<GlobalCollectionManagerRef>,
        externals: Option<ProcessChainExternalsRef>,
    ) -> Self {
        Self {
            servers,
            tunnel_manager,
            limiter_manager,
            stat_manager,
            self_cert_mgr,
            global_process_chains,
            global_collection_manager,
            js_externals: externals,
            stack_manager: StackManagerWeakRef::new(),
            acme_manager: None,
        }
    }

    pub fn with_stack_manager(mut self, stack_manager: StackManagerWeakRef) -> Self {
        self.stack_manager = stack_manager;
        self
    }

    pub fn with_acme_manager(mut self, acme_manager: Option<AcmeCertManagerRef>) -> Self {
        self.acme_manager = acme_manager;
        self
    }
}

impl StackContext for TlsStackContext {
    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tls
    }
}

/// Where the certificates of the configured hosts come from.
#[derive(Clone)]
struct TlsCertSources {
    files: Arc<ResolvesServerCertUsingSni>,
    identities: Option<Arc<IdentityCertResolver>>,
}

struct TlsConnectionHandler {
    stack_id: String,
    env: Arc<TlsStackContext>,
    executor: ProcessChainLibExecutor,
    connection_manager: Option<ConnectionManagerRef>,
    certs: Arc<dyn ResolvesServerCert>,
    cert_sources: TlsCertSources,
    alpn_protocols: Vec<Vec<u8>>,
    server_config: Arc<ServerConfig>,
    io_dump: Option<IoDumpStackConfig>,
    trusted_upstreams: Vec<TrustedUpstreamMatcher>,
    stream_idle_timeout: std::time::Duration,
}

impl TlsConnectionHandler {
    async fn create(
        stack_id: String,
        hook_point: ProcessChainConfigs,
        certs: Vec<TlsDomainConfig>,
        identity_certs: Option<TlsIdentityCertConfig>,
        alpn_protocols: Vec<Vec<u8>>,
        env: Arc<TlsStackContext>,
        connection_manager: Option<ConnectionManagerRef>,
        io_dump: Option<IoDumpStackConfig>,
        trusted_upstreams: Vec<String>,
        stream_idle_timeout: std::time::Duration,
    ) -> StackResult<Self> {
        let (executor, _) = create_process_chain_executor(
            &hook_point,
            env.global_process_chains.clone(),
            env.global_collection_manager.clone(),
            Some(get_external_commands(Arc::downgrade(&env.servers))),
            env.externals().clone(),
        )
        .await
        .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        let (certs, cert_sources) = Self::build_cert_resolver(certs, identity_certs, env.as_ref())?;
        let server_config = Self::build_server_config(certs.clone(), &alpn_protocols)?;
        Ok(Self {
            stack_id,
            env,
            executor,
            connection_manager,
            certs,
            cert_sources,
            alpn_protocols,
            server_config,
            io_dump,
            trusted_upstreams: parse_proxy_protocol_trusted_upstreams(&trusted_upstreams)?,
            stream_idle_timeout,
        })
    }

    async fn rebuild_with_hook_point(&self, hook_point: ProcessChainConfigs) -> StackResult<Self> {
        let (executor, _) = create_process_chain_executor(
            &hook_point,
            self.env.global_process_chains.clone(),
            self.env.global_collection_manager.clone(),
            Some(get_external_commands(Arc::downgrade(&self.env.servers))),
            self.env.externals().clone(),
        )
        .await
        .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        Ok(Self {
            stack_id: self.stack_id.clone(),
            env: self.env.clone(),
            executor,
            connection_manager: self.connection_manager.clone(),
            certs: self.certs.clone(),
            cert_sources: self.cert_sources.clone(),
            alpn_protocols: self.alpn_protocols.clone(),
            server_config: self.server_config.clone(),
            io_dump: self.io_dump.clone(),
            trusted_upstreams: self.trusted_upstreams.clone(),
            stream_idle_timeout: self.stream_idle_timeout,
        })
    }

    fn build_cert_resolver(
        certs: Vec<TlsDomainConfig>,
        identity_certs: Option<TlsIdentityCertConfig>,
        env: &TlsStackContext,
    ) -> StackResult<(Arc<dyn ResolvesServerCert>, TlsCertSources)> {
        let crypto_provider = rustls::crypto::ring::default_provider();
        let cert_resolver = Arc::new(ResolvesServerCertUsingSni::new());
        let mut self_cert = false;
        for cert_config in certs.into_iter() {
            if cert_config.domain == "*" {
                self_cert = true;
                continue;
            }
            match (cert_config.certs, cert_config.key) {
                (Some(certs), Some(key)) => {
                    let cert_key = CertifiedKey::from_der(certs, key, &crypto_provider).map_err(
                        into_stack_err!(
                            StackErrorCode::InvalidTlsCert,
                            "parse {} cert failed",
                            cert_config.domain
                        ),
                    )?;
                    cert_resolver
                        .add(&cert_config.domain, cert_key)
                        .map_err(|e| {
                            stack_err!(
                                StackErrorCode::InvalidConfig,
                                "add {} cert failed.err {}",
                                cert_config.domain,
                                e
                            )
                        })?;
                }
                (None, None) => {}
                _ => {
                    return Err(stack_err!(
                        StackErrorCode::InvalidConfig,
                        "cert and key must both be configured for {}",
                        cert_config.domain
                    ));
                }
            }
        }
        let mut sources = TlsCertSources {
            files: cert_resolver.clone(),
            identities: None,
        };
        let mut cert: Arc<dyn ResolvesServerCert> = cert_resolver;
        if let Some(identity_certs) = identity_certs {
            let identities = IdentityCertResolver::new(identity_certs, Some(cert));
            sources.identities = Some(identities.clone());
            cert = identities;
        }

        let resolver = Arc::new(
            TlsCertResolver::new(cert, self_cert.then(|| env.self_cert_mgr.clone()))
                .with_acme_resolver(
                    env.acme_manager
                        .as_ref()
                        .map(|manager| manager.clone() as Arc<dyn ResolvesServerCert>),
                ),
        );
        Ok((resolver, sources))
    }

    fn build_server_config(
        certs: Arc<dyn ResolvesServerCert>,
        alpn_protocols: &[Vec<u8>],
    ) -> StackResult<Arc<ServerConfig>> {
        let mut server_config =
            ServerConfig::builder_with_provider(Arc::new(crate::tls_server_crypto_provider()))
                .with_protocol_versions(rustls::DEFAULT_VERSIONS)
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(certs);
        server_config.alpn_protocols = alpn_protocols.to_vec();

        Ok(Arc::new(server_config))
    }

    async fn handle_connect(
        &self,
        mut stream: StatStream<TcpStream>,
        local_addr: SocketAddr,
        compose_stat: MutComposedSpeedStatRef,
    ) -> StackResult<()> {
        let remote_addr = stream.raw_stream().peer_addr().map_err(into_stack_err!(
            StackErrorCode::ServerError,
            "read remote addr failed"
        ))?;
        let (stream, proxy_source_addr) = probe_proxy_protocol_stream_from_trusted_upstream(
            Box::new(stream),
            remote_addr,
            &self.trusted_upstreams,
        )
        .await?;
        let request_source_addr = proxy_source_addr.unwrap_or(remote_addr);
        let mut request = StreamRequest::new(stream, local_addr);
        request.source_addr = Some(request_source_addr);
        request.conn_source_addr = Some(remote_addr);
        request.real_source_addr = proxy_source_addr;
        request.dest_port = local_addr.port();
        if let Some(device_info) = self
            .connection_manager
            .as_ref()
            .and_then(|manager| manager.get_device_info_by_source(request_source_addr.ip()))
        {
            request.source_mac = device_info.mac().map(|v| v.to_string());
            request.source_hostname = device_info.hostname().map(|v| v.to_string());
            request.source_online_secs = Some(device_info.today_online_seconds().to_string());
        }
        let source_online_secs = request.source_online_secs.clone();
        let context = StackStreamContext::from_request(self.stack_id.clone(), &request);
        let stream = request
            .incoming_stream
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| {
                stack_err!(
                    StackErrorCode::StreamError,
                    "listener stream is unavailable"
                )
            })?;
        self.handle_tls_stream(stream, context, compose_stat, source_online_secs)
            .await
    }

    async fn handle_tls_stream(
        &self,
        stream: Box<dyn buckyos_kit::AsyncStream>,
        mut context: StackStreamContext,
        compose_stat: MutComposedSpeedStatRef,
        source_online_secs: Option<String>,
    ) -> StackResult<()> {
        let Some(tls_stream) = accept_tls_stream(stream, self.server_config.clone())
            .await
            .map_err(into_stack_err!(StackErrorCode::StreamError))?
        else {
            return Ok(());
        };
        let server_name = {
            let (_, conn) = tls_stream.get_ref();
            conn.server_name().map(|s| s.to_string())
        };
        let Some(server_name) = server_name else {
            return Ok(());
        };
        log::debug!(
            "accept tls stream from {} to {} name {}",
            context
                .source_addr
                .or(context.conn_source_addr)
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            context
                .dest_addr
                .map(|addr| addr.to_string())
                .unwrap_or_else(|| "unknown".to_string()),
            server_name
        );
        let request_stream: Box<dyn buckyos_kit::AsyncStream> =
            if let Some(io_dump) = self.io_dump.clone() {
                Box::new(DumpStream::new(
                    tls_stream,
                    io_dump,
                    context
                        .conn_source_addr
                        .or(context.source_addr)
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                    context
                        .dest_addr
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "unknown".to_string()),
                ))
            } else {
                Box::new(tls_stream)
            };
        context.dest_host = Some(server_name);
        let request = context.create_request(request_stream);
        self.handle_stream(request, context, compose_stat, source_online_secs)
            .await
    }

    async fn handle_stream(
        &self,
        request: StreamRequest,
        mut context: StackStreamContext,
        compose_stat: MutComposedSpeedStatRef,
        source_online_secs: Option<String>,
    ) -> StackResult<()> {
        let servers = self.env.servers.clone();
        let executor = self.executor.fork();
        let global_env = executor.global_env().clone();
        let (ret, stream) = execute_stream_chain(executor, request)
            .await
            .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        context.refresh_from_env(&global_env).await?;
        if let Some(real_source_addr) = get_source_addr_from_req_env(&global_env)
            .await
            .and_then(|addr| addr.parse::<SocketAddr>().ok())
        {
            context.real_source_addr = Some(real_source_addr);
        }
        let stream_info = context.stream_info(source_online_secs);
        if ret.is_control() {
            if ret.is_drop() {
                return Ok(());
            } else if ret.is_reject() {
                return Ok(());
            }

            if let Some(CommandControl::Error(ret)) = ret.as_control() {
                return Err(stack_err!(
                    StackErrorCode::ProcessChainError,
                    "process chain error: {}",
                    ret.value
                ));
            }

            if let Some(CommandControl::Return(ret)) = ret.as_control() {
                let value = if let CollectionValue::String(value) = &(ret.value) {
                    value
                } else {
                    return Ok(());
                };
                if let Some(list) = shlex::split(value.as_str()) {
                    if list.is_empty() {
                        return Ok(());
                    }

                    let (limiter_id, down_speed, up_speed) =
                        get_limit_info(global_env.clone()).await?;
                    let upper = if limiter_id.is_some() {
                        self.env.limiter_manager.get_limiter(limiter_id.unwrap())
                    } else {
                        None
                    };
                    let limiter = if down_speed.is_some() && up_speed.is_some() {
                        Some(Limiter::new(
                            upper,
                            Some(1),
                            down_speed.map(|v| v as u32),
                            up_speed.map(|v| v as u32),
                        ))
                    } else {
                        upper
                    };

                    let stat_group_ids = get_stat_info(global_env).await?;
                    let speed_groups = self
                        .env
                        .stat_manager
                        .get_speed_stats(stat_group_ids.as_slice());
                    compose_stat.set_external_stats(speed_groups);

                    let cmd = list[0].as_str();
                    match cmd {
                        "forward" => {
                            if list.len() < 2 {
                                return Err(stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "invalid forward command"
                                ));
                            }
                            let target = list[1].as_str();
                            let stream = if limiter.is_some() {
                                let (read_limit, write_limit) =
                                    limiter.as_ref().unwrap().new_limit_session();
                                let limit_stream =
                                    LimitStream::new(stream, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                stream
                            };
                            stream_forward(
                                stream,
                                target,
                                &self.env.tunnel_manager,
                                Some(&stream_info),
                                self.stream_idle_timeout,
                                self.env.tunnel_manager.connect_timeout(),
                            )
                            .await?;
                        }
                        "forward-group" => {
                            if list.len() < 2 {
                                return Err(stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "invalid forward-group command"
                                ));
                            }
                            let plan = ForwardPlan::decode(list[1].as_str()).map_err(|e| {
                                stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "invalid forward plan: {}",
                                    e
                                )
                            })?;
                            let stream = if limiter.is_some() {
                                let (read_limit, write_limit) =
                                    limiter.as_ref().unwrap().new_limit_session();
                                let limit_stream =
                                    LimitStream::new(stream, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                stream
                            };
                            stream_forward_group(
                                stream,
                                &plan,
                                &self.env.tunnel_manager,
                                Some(&stream_info),
                                self.stream_idle_timeout,
                                self.env.tunnel_manager.connect_timeout(),
                            )
                            .await?;
                        }
                        "server" => {
                            if list.len() < 2 {
                                return Err(stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "invalid server command"
                                ));
                            }
                            let server_name = list[1].as_str();

                            let stream = if limiter.is_some() {
                                let (read_limit, write_limit) =
                                    limiter.as_ref().unwrap().new_limit_session();
                                let limit_stream =
                                    LimitStream::new(stream, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                stream
                            };

                            if let Some(server) = servers.get_server(server_name) {
                                match server {
                                    Server::Http(http_server) => {
                                        if let Err(e) = hyper_serve_http(
                                            stream,
                                            http_server,
                                            stream_info.clone(),
                                        )
                                        .await
                                        {
                                            log::error!("hyper serve http failed: {}", e);
                                        }
                                    }
                                    Server::Stream(server) => {
                                        server
                                            .serve_connection(stream, stream_info.clone())
                                            .await
                                            .map_err(into_stack_err!(
                                                StackErrorCode::InvalidConfig
                                            ))?;
                                    }
                                    _ => {
                                        return Err(stack_err!(
                                            StackErrorCode::InvalidConfig,
                                            "unsupported server type"
                                        ));
                                    }
                                }
                            }
                        }
                        "stack" => {
                            if list.len() != 2 {
                                return Err(stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "invalid stack command"
                                ));
                            }
                            let stream = if limiter.is_some() {
                                let (read_limit, write_limit) =
                                    limiter.as_ref().unwrap().new_limit_session();
                                Box::new(LimitStream::new(stream, read_limit, write_limit))
                            } else {
                                stream
                            };
                            let stack_manager =
                                self.env.stack_manager.upgrade().ok_or_else(|| {
                                    stack_err!(
                                        StackErrorCode::StackNotFound,
                                        "stack manager is unavailable for handoff from {}",
                                        self.stack_id
                                    )
                                })?;
                            stack_manager
                                .serve_stream(list[1].as_str(), stream, context)
                                .await?;
                        }
                        v => {
                            log::error!("unknown command: {}", v);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

pub struct TlsStack {
    id: String,
    bind_addr: String,
    concurrency: u32,
    connection_manager: Option<ConnectionManagerRef>,
    handler: Arc<RwLock<Arc<TlsConnectionHandler>>>,
    prepare_handler: Arc<RwLock<Option<Arc<TlsConnectionHandler>>>>,
    reuse_address: bool,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for TlsStack {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.lock().unwrap().take() {
            handle.abort();
        }
    }
}

impl TlsStack {
    pub fn builder() -> TlsStackBuilder {
        TlsStackBuilder::new()
    }

    async fn create(config: TlsStackBuilder) -> StackResult<Self> {
        if config.id.is_none() {
            return Err(stack_err!(StackErrorCode::InvalidConfig, "id is required"));
        }
        if config.bind.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "bind is required"
            ));
        }
        if config.hook_point.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "hook_point is required"
            ));
        }
        if config.stack_context.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "stack_context is required"
            ));
        }

        let id = config.id.unwrap();
        let bind_addr = config.bind.unwrap();
        let env = config.stack_context.unwrap();
        let handler = TlsConnectionHandler::create(
            id.clone(),
            config.hook_point.unwrap(),
            config.certs,
            config.identity_certs,
            config.alpn_protocols,
            env,
            config.connection_manager.clone(),
            config.io_dump,
            config.trusted_upstreams,
            config.stream_idle_timeout,
        )
        .await?;

        Ok(Self {
            id,
            bind_addr,
            concurrency: config.concurrency,
            connection_manager: config.connection_manager,
            handler: Arc::new(RwLock::new(Arc::new(handler))),
            prepare_handler: Arc::new(Default::default()),
            reuse_address: config.reuse_address,
            handle: Mutex::new(None),
        })
    }

    async fn start_listener(&self) -> StackResult<JoinHandle<()>> {
        let addr: SocketAddr = self.bind_addr.parse().map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "invalid bind address {}",
            self.bind_addr
        ))?;
        let sockaddr: socket2::SockAddr = addr.into();
        let domain = match addr {
            std::net::SocketAddr::V4(_) => socket2::Domain::IPV4,
            std::net::SocketAddr::V6(_) => socket2::Domain::IPV6,
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(into_stack_err!(
                    StackErrorCode::IoError,
                    "create socket error"
                ))?;
        super::try_enable_dual_stack(&socket, addr);

        socket.set_nonblocking(true).map_err(into_stack_err!(
            StackErrorCode::IoError,
            "set nonblocking error"
        ))?;
        super::set_tcp_reuse_address(&socket, self.reuse_address).map_err(into_stack_err!(
            StackErrorCode::IoError,
            "set reuse address error"
        ))?;
        socket.bind(&sockaddr).map_err(into_stack_err!(
            StackErrorCode::BindFailed,
            "bind {} error",
            self.bind_addr
        ))?;
        socket.listen(1024).map_err(into_stack_err!(
            StackErrorCode::ListenFailed,
            "listen error"
        ))?;
        #[cfg(unix)]
        let std_listener = unsafe { std::net::TcpListener::from_raw_fd(socket.into_raw_fd()) };
        #[cfg(windows)]
        let std_listener =
            unsafe { std::net::TcpListener::from_raw_socket(socket.into_raw_socket()) };

        let listener = tokio::net::TcpListener::from_std(std_listener)
            .map_err(into_stack_err!(StackErrorCode::BindFailed))?;
        let handler = self.handler.clone();
        let connection_manager = self.connection_manager.clone();
        let semaphore = Arc::new(Semaphore::new(
            (self.concurrency as usize).min(Semaphore::MAX_PERMITS),
        ));
        let handle = tokio::spawn(async move {
            loop {
                let permit = match semaphore.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(e) => {
                        log::error!("tls accept semaphore closed: {e}, stop accepting");
                        break;
                    }
                };
                let (stream, remote_addr) = match listener.accept().await {
                    Ok(s) => s,
                    Err(e) => {
                        log::error!("accept tcp stream failed: {}", e);
                        continue;
                    }
                };
                crate::enable_tcp_nodelay(&stream);

                let local_addr = match stream.local_addr() {
                    Ok(addr) => addr,
                    Err(e) => {
                        log::error!("get remote addr failed: {}", e);
                        continue;
                    }
                };

                log::debug!("accept tcp stream from {} to {}", remote_addr, local_addr);
                let compose_stat = MutComposedSpeedStat::new();
                let stat_stream = StatStream::new_with_tracker(stream, compose_stat.clone());
                let speed = stat_stream.get_speed_stat();
                let handler_snapshot = {
                    let handler = handler.read().unwrap();
                    handler.clone()
                };
                let handle = tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handler_snapshot
                        .handle_connect(stat_stream, local_addr, compose_stat)
                        .await
                    {
                        log::error!("handle tcp stream failed: {}", e);
                    }
                });

                if let Some(connection_manager) = &connection_manager {
                    let controller = HandleConnectionController::new(handle);
                    connection_manager.add_connection(ConnectionInfo::new(
                        remote_addr.to_string(),
                        local_addr.to_string(),
                        StackProtocol::Tls,
                        speed,
                        controller,
                    ));
                }
            }
        });
        Ok(handle)
    }
}

#[async_trait::async_trait]
impl Stack for TlsStack {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tls
    }

    fn get_bind_addr(&self) -> String {
        self.bind_addr.clone()
    }

    async fn start(&self) -> StackResult<()> {
        {
            if self.handle.lock().unwrap().is_some() {
                return Ok(());
            }
        }
        let handle = self.start_listener().await?;
        *self.handle.lock().unwrap() = Some(handle);
        Ok(())
    }

    async fn prepare_update(
        &self,
        config: Arc<dyn StackConfig>,
        context: Option<Arc<dyn StackContext>>,
    ) -> StackResult<()> {
        let config = config
            .as_ref()
            .as_any()
            .downcast_ref::<TlsStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tls stack config"
            ))?;
        if config.id != self.id {
            return Err(stack_err!(StackErrorCode::InvalidConfig, "id unmatch"));
        }
        if config.bind.to_string() != self.bind_addr {
            return Err(stack_err!(StackErrorCode::BindUnmatched, "bind unmatch"));
        }

        if normalize_concurrency(config.concurrency.unwrap_or(DEFAULT_TLS_CONCURRENCY))
            != self.concurrency
        {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "concurrency unmatch"
            ));
        }

        if config
            .reuse_address
            .unwrap_or(super::DEFAULT_TCP_REUSE_ADDRESS)
            != self.reuse_address
        {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "reuse_address unmatch"
            ));
        }

        let env = match context {
            Some(context) => {
                let tls_context = context
                    .as_ref()
                    .as_any()
                    .downcast_ref::<TlsStackContext>()
                    .ok_or(stack_err!(
                        StackErrorCode::InvalidConfig,
                        "invalid tls stack context"
                    ))?;
                Arc::new(tls_context.clone())
            }
            None => self.handler.read().unwrap().env.clone(),
        };

        let alpn_protocols = config
            .alpn_protocols
            .clone()
            .unwrap_or_else(|| vec!["http/1.1".to_string()])
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        let cert_list = build_tls_domain_configs(config).await?;

        let new_handler = TlsConnectionHandler::create(
            self.id.clone(),
            config.hook_point.clone(),
            cert_list,
            build_tls_identity_cert_config(&config.hosts, config.identity_manager.as_ref())?,
            alpn_protocols,
            env,
            self.connection_manager.clone(),
            create_io_dump_stack_config(
                &config.id,
                config.io_dump_file.as_deref(),
                config.io_dump_rotate_size.as_deref(),
                config.io_dump_rotate_max_files,
                config.io_dump_max_upload_bytes_per_conn.as_deref(),
                config.io_dump_max_download_bytes_per_conn.as_deref(),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::InvalidConfig, "{e}"))?,
            config.trusted_upstreams.clone(),
            stream_idle_timeout_from_secs(config.stream_idle_timeout),
        )
        .await?;

        *self.prepare_handler.write().unwrap() = Some(Arc::new(new_handler));
        Ok(())
    }

    async fn commit_update(&self) {
        if let Some(handler) = self.prepare_handler.write().unwrap().take() {
            *self.handler.write().unwrap() = handler;
        }
    }

    async fn rollback_update(&self) {
        self.prepare_handler.write().unwrap().take();
    }

    fn as_stream_stack(&self) -> Option<&dyn StreamStack> {
        Some(self)
    }

    fn tls_host_certificates(&self) -> Vec<TlsHostCertificate> {
        let sources = self.handler.read().unwrap().cert_sources.clone();
        let mut certificates = sources
            .identities
            .map(|identities| identities.host_certificates())
            .unwrap_or_default();
        certificates.extend(sources.files.host_certificates());
        certificates
    }
}

#[async_trait::async_trait]
impl StreamStack for TlsStack {
    async fn serve_stream(
        &self,
        stream: Box<dyn buckyos_kit::AsyncStream>,
        context: StackStreamContext,
    ) -> StackResult<()> {
        let handler = self.handler.read().unwrap().clone();
        let compose_stat = MutComposedSpeedStat::new();
        let stream = StatStream::new_with_tracker(stream, compose_stat.clone());
        handler
            .handle_tls_stream(Box::new(stream), context, compose_stat, None)
            .await
    }
}

pub struct TlsDomainConfig {
    pub domain: String,
    pub certs: Option<Vec<CertificateDer<'static>>>,
    pub key: Option<PrivateKeyDer<'static>>,
}

// 为TlsDomainConfig实现Clone trait
impl Clone for TlsDomainConfig {
    fn clone(&self) -> Self {
        Self {
            domain: self.domain.clone(),
            certs: self.certs.clone(),
            key: match &self.key {
                None => None,
                Some(PrivateKeyDer::Pkcs8(key)) => Some(PrivateKeyDer::Pkcs8(key.clone_key())),
                Some(PrivateKeyDer::Pkcs1(key)) => Some(PrivateKeyDer::Pkcs1(key.clone_key())),
                Some(PrivateKeyDer::Sec1(key)) => Some(PrivateKeyDer::Sec1(key.clone_key())),
                Some(_) => panic!("Unsupported key type"),
            },
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TlsIdentityManagerConfig {
    #[serde(
        default,
        alias = "public_root",
        alias = "public_identity_root",
        alias = "public_identity_root_path",
        skip_serializing_if = "Option::is_none"
    )]
    pub public_root_path: Option<String>,
    #[serde(
        default,
        alias = "security_root",
        skip_serializing_if = "Option::is_none"
    )]
    pub security_root_path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(untagged)]
pub enum TlsHostConfig {
    Host(String),
    Cert(TlsHostCertConfig),
}

impl TlsHostConfig {
    fn identity_host(&self) -> Option<&str> {
        match self {
            Self::Host(host) => Some(host.as_str()),
            Self::Cert(_) => None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct TlsHostCertConfig {
    #[serde(alias = "domain")]
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TlsStackConfig {
    pub id: String,
    pub protocol: StackProtocol,
    pub bind: std::net::SocketAddr,
    pub hook_point: Vec<crate::ProcessChainConfig>,
    #[serde(default)]
    pub hosts: Vec<TlsHostConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_manager: Option<TlsIdentityManagerConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn_protocols: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_dump_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_dump_rotate_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_dump_rotate_max_files: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_dump_max_upload_bytes_per_conn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub io_dump_max_download_bytes_per_conn: Option<String>,
    pub reuse_address: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_upstreams: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_idle_timeout: Option<u64>,
}

async fn build_tls_domain_configs(config: &TlsStackConfig) -> StackResult<Vec<TlsDomainConfig>> {
    let mut cert_list = Vec::new();
    for host_config in config.hosts.iter() {
        let TlsHostConfig::Cert(host_config) = host_config else {
            continue;
        };
        match (
            host_config.cert_path.as_deref(),
            host_config.key_path.as_deref(),
        ) {
            (Some(cert_path), Some(key_path)) => {
                if !std::path::Path::new(cert_path).is_absolute()
                    || !std::path::Path::new(key_path).is_absolute()
                {
                    return Err(stack_err!(
                        StackErrorCode::InvalidConfig,
                        "cert_path and key_path must be absolute paths for {}",
                        host_config.host
                    ));
                }
                let certs = load_certs(cert_path).await?;
                let key = load_key(key_path).await?;
                cert_list.push(TlsDomainConfig {
                    domain: host_config.host.clone(),
                    certs: Some(certs),
                    key: Some(key),
                });
            }
            _ => {
                return Err(stack_err!(
                    StackErrorCode::InvalidConfig,
                    "cert_path and key_path must both be configured for {}",
                    host_config.host
                ));
            }
        }
    }
    Ok(cert_list)
}

impl crate::StackConfig for TlsStackConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tls
    }

    fn get_config_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

fn normalize_concurrency(concurrency: u32) -> u32 {
    if concurrency == 0 {
        u32::MAX
    } else {
        concurrency
    }
}

pub(crate) fn build_identity_cert_config(
    hosts: &[String],
    identity_manager: Option<&TlsIdentityManagerConfig>,
) -> StackResult<Option<TlsIdentityCertConfig>> {
    let hosts = hosts
        .iter()
        .map(|host| host.trim())
        .filter(|host| !host.is_empty())
        .collect::<Vec<_>>();
    if hosts.is_empty() {
        return Ok(None);
    }

    let mut roots = IdentityRoots::from_env_or_buckyos_root().map_err(|e| {
        stack_err!(
            StackErrorCode::InvalidConfig,
            "load identity manager roots failed: {}",
            e
        )
    })?;
    if let Some(identity_manager) = identity_manager {
        if let Some(public_root_path) = identity_manager.public_root_path.as_ref() {
            roots.public_root = public_root_path.into();
        }
        if let Some(security_root_path) = identity_manager.security_root_path.as_ref() {
            roots.security_root = security_root_path.into();
        }
    }

    let mut identity_hosts = Vec::with_capacity(hosts.len());
    for host in hosts {
        identity_hosts.push(TlsIdentityHost::new(&roots, host).map_err(|e| {
            stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid TLS identity host {}: {}",
                host,
                e
            )
        })?);
    }

    Ok(Some(TlsIdentityCertConfig {
        roots,
        hosts: identity_hosts,
        refresh_interval: Duration::from_secs(DEFAULT_IDENTITY_CERT_REFRESH_INTERVAL_SECS),
    }))
}

fn build_tls_identity_cert_config(
    hosts: &[TlsHostConfig],
    identity_manager: Option<&TlsIdentityManagerConfig>,
) -> StackResult<Option<TlsIdentityCertConfig>> {
    let hosts = hosts
        .iter()
        .filter_map(|host| host.identity_host().map(ToOwned::to_owned))
        .collect::<Vec<_>>();
    build_identity_cert_config(&hosts, identity_manager)
}

pub struct TlsStackFactory {
    connection_manager: ConnectionManagerRef,
}

impl TlsStackFactory {
    pub fn new(connection_manager: ConnectionManagerRef) -> Self {
        Self { connection_manager }
    }
}

#[async_trait::async_trait]
impl crate::StackFactory for TlsStackFactory {
    async fn create(
        &self,
        config: Arc<dyn crate::StackConfig>,
        context: Arc<dyn crate::StackContext>,
    ) -> crate::StackResult<crate::StackRef> {
        let config = config
            .as_any()
            .downcast_ref::<TlsStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tls stack config"
            ))?;

        let cert_list = build_tls_domain_configs(config).await?;
        let identity_certs =
            build_tls_identity_cert_config(&config.hosts, config.identity_manager.as_ref())?;

        let stack_context = context
            .as_ref()
            .as_any()
            .downcast_ref::<TlsStackContext>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tls stack context"
            ))?;
        let stack_context = Arc::new(stack_context.clone());
        let io_dump = create_io_dump_stack_config(
            &config.id,
            config.io_dump_file.as_deref(),
            config.io_dump_rotate_size.as_deref(),
            config.io_dump_rotate_max_files,
            config.io_dump_max_upload_bytes_per_conn.as_deref(),
            config.io_dump_max_download_bytes_per_conn.as_deref(),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::InvalidConfig, "{e}"))?;

        let stack = TlsStack::builder()
            .id(config.id.clone())
            .bind(config.bind.to_string())
            .connection_manager(self.connection_manager.clone())
            .hook_point(config.hook_point.clone())
            .add_certs(cert_list)
            .identity_certs(identity_certs)
            .concurrency(config.concurrency.unwrap_or(DEFAULT_TLS_CONCURRENCY))
            .alpn_protocols(
                config
                    .alpn_protocols
                    .clone()
                    .unwrap_or(vec!["http/1.1".to_string()])
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect(),
            )
            .reuse_address(
                config
                    .reuse_address
                    .unwrap_or(super::DEFAULT_TCP_REUSE_ADDRESS),
            )
            .trusted_upstreams(config.trusted_upstreams.clone())
            .stream_idle_timeout(stream_idle_timeout_from_secs(config.stream_idle_timeout))
            .stack_context(stack_context)
            .io_dump(io_dump)
            .build()
            .await?;
        Ok(Arc::new(stack))
    }
}

pub struct TlsStackBuilder {
    id: Option<String>,
    bind: Option<String>,
    hook_point: Option<ProcessChainConfigs>,
    certs: Vec<TlsDomainConfig>,
    identity_certs: Option<TlsIdentityCertConfig>,
    concurrency: u32,
    connection_manager: Option<ConnectionManagerRef>,
    alpn_protocols: Vec<Vec<u8>>,
    stack_context: Option<Arc<TlsStackContext>>,
    io_dump: Option<IoDumpStackConfig>,
    reuse_address: bool,
    trusted_upstreams: Vec<String>,
    stream_idle_timeout: std::time::Duration,
}

impl TlsStackBuilder {
    fn new() -> Self {
        Self {
            id: None,
            bind: None,
            hook_point: None,
            certs: vec![],
            identity_certs: None,
            concurrency: normalize_concurrency(DEFAULT_TLS_CONCURRENCY),
            connection_manager: None,
            alpn_protocols: vec![],
            stack_context: None,
            io_dump: None,
            reuse_address: super::DEFAULT_TCP_REUSE_ADDRESS,
            trusted_upstreams: Vec::new(),
            stream_idle_timeout: stream_idle_timeout_from_secs(None),
        }
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn bind(mut self, bind: impl Into<String>) -> Self {
        self.bind = Some(bind.into());
        self
    }

    pub fn add_certs(mut self, certs: Vec<TlsDomainConfig>) -> Self {
        self.certs.extend(certs);
        self
    }

    pub(crate) fn identity_certs(mut self, identity_certs: Option<TlsIdentityCertConfig>) -> Self {
        self.identity_certs = identity_certs;
        self
    }

    pub fn hook_point(mut self, hook_point: ProcessChainConfigs) -> Self {
        self.hook_point = Some(hook_point);
        self
    }

    pub fn connection_manager(mut self, connection_manager: ConnectionManagerRef) -> Self {
        self.connection_manager = Some(connection_manager);
        self
    }

    pub fn stack_context(mut self, stack_context: Arc<TlsStackContext>) -> Self {
        self.stack_context = Some(stack_context);
        self
    }

    pub fn concurrency(mut self, concurrency: u32) -> Self {
        self.concurrency = normalize_concurrency(concurrency);
        self
    }

    pub fn alpn_protocols(mut self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        self.alpn_protocols = alpn_protocols;
        self
    }

    pub fn io_dump(mut self, io_dump: Option<IoDumpStackConfig>) -> Self {
        self.io_dump = io_dump;
        self
    }

    pub fn reuse_address(mut self, reuse_address: bool) -> Self {
        self.reuse_address = reuse_address;
        self
    }

    pub fn trusted_upstreams(mut self, trusted_upstreams: Vec<String>) -> Self {
        self.trusted_upstreams = trusted_upstreams;
        self
    }

    pub fn stream_idle_timeout(mut self, stream_idle_timeout: std::time::Duration) -> Self {
        self.stream_idle_timeout = stream_idle_timeout;
        self
    }

    pub async fn build(self) -> StackResult<TlsStack> {
        let stack = TlsStack::create(self).await?;
        Ok(stack)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "tls_stack_tests.rs"]
mod tests;
