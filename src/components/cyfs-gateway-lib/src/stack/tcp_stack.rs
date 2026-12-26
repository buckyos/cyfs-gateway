use super::{
    Stack, StackManagerWeakRef, StackStreamContext, StreamStack, get_limit_info,
    get_source_addr_from_req_env, parse_proxy_protocol_trusted_upstreams,
    probe_proxy_protocol_stream_from_trusted_upstream, stream_forward, stream_forward_group,
    stream_idle_timeout_from_secs,
};
use crate::forward::ForwardPlan;

#[cfg(target_os = "linux")]
use super::{has_root_privileges, set_socket_opt};

use super::StackResult;
use crate::global_process_chains::{
    GlobalProcessChainsRef, create_process_chain_executor, execute_stream_chain,
};
use crate::stack::limiter::Limiter;
use crate::{
    ConnectionInfo, ConnectionManagerRef, DumpStream, GlobalCollectionManagerRef,
    HandleConnectionController, IoDumpStackConfig, ProcessChainExternalsRef, LimiterManagerRef,
    MutComposedSpeedStat, MutComposedSpeedStatRef, ProcessChainConfig, ProcessChainConfigs,
    ServerManagerRef, StackConfig, StackContext, StackErrorCode, StackFactory, StackProtocol,
    StackRef, StatManagerRef, TrustedUpstreamMatcher, TunnelManager, create_io_dump_stack_config,
    get_external_commands, get_stat_info, hyper_serve_http, into_stack_err, stack_err,
};
use cyfs_process_chain::{CollectionValue, CommandControl, ProcessChainLibExecutor, StreamRequest};
use serde::{Deserialize, Serialize};
use buckyos_io::{LimitStream, StatStream};
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::fd::{FromRawFd, IntoRawFd};
#[cfg(windows)]
use std::os::windows::io::{FromRawSocket, IntoRawSocket};
use std::sync::{Arc, Mutex, RwLock};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

const DEFAULT_TCP_CONCURRENCY: u32 = 0;

#[derive(Clone)]
pub struct TcpStackContext {
    pub servers: ServerManagerRef,
    pub tunnel_manager: TunnelManager,
    pub limiter_manager: LimiterManagerRef,
    pub stat_manager: StatManagerRef,
    pub global_process_chains: Option<GlobalProcessChainsRef>,
    pub global_collection_manager: Option<GlobalCollectionManagerRef>,
    /// Shared command registry. The field name is retained for existing struct literals.
    pub js_externals: Option<ProcessChainExternalsRef>,
    pub stack_manager: StackManagerWeakRef,
}

impl TcpStackContext {
    pub fn externals(&self) -> &Option<ProcessChainExternalsRef> {
        &self.js_externals
    }

    pub fn new(
        servers: ServerManagerRef,
        tunnel_manager: TunnelManager,
        limiter_manager: LimiterManagerRef,
        stat_manager: StatManagerRef,
        global_process_chains: Option<GlobalProcessChainsRef>,
        global_collection_manager: Option<GlobalCollectionManagerRef>,
        externals: Option<ProcessChainExternalsRef>,
    ) -> Self {
        Self {
            servers,
            tunnel_manager,
            limiter_manager,
            stat_manager,
            global_process_chains,
            global_collection_manager,
            js_externals: externals,
            stack_manager: StackManagerWeakRef::new(),
        }
    }

    pub fn with_stack_manager(mut self, stack_manager: StackManagerWeakRef) -> Self {
        self.stack_manager = stack_manager;
        self
    }
}

impl StackContext for TcpStackContext {
    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tcp
    }
}

struct TcpConnectionHandler {
    stack_id: String,
    env: Arc<TcpStackContext>,
    executor: ProcessChainLibExecutor,
    connection_manager: Option<ConnectionManagerRef>,
    io_dump: Option<IoDumpStackConfig>,
    trusted_upstreams: Vec<TrustedUpstreamMatcher>,
    stream_idle_timeout: std::time::Duration,
}

impl TcpConnectionHandler {
    async fn create(
        stack_id: String,
        hook_point: ProcessChainConfigs,
        env: Arc<TcpStackContext>,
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
        Ok(Self {
            stack_id,
            env,
            executor,
            connection_manager,
            io_dump,
            trusted_upstreams: parse_proxy_protocol_trusted_upstreams(&trusted_upstreams)?,
            stream_idle_timeout,
        })
    }

    async fn rebuild_with_hook_point(
        &self,
        hook_point: ProcessChainConfigs,
        io_dump: Option<IoDumpStackConfig>,
    ) -> StackResult<Self> {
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
            io_dump,
            trusted_upstreams: self.trusted_upstreams.clone(),
            stream_idle_timeout: self.stream_idle_timeout,
        })
    }

    async fn handle_connect(
        &self,
        mut stream: StatStream<TcpStream>,
        dest_addr: SocketAddr,
        compose_stat: MutComposedSpeedStatRef,
    ) -> StackResult<()> {
        let remote_addr = stream.raw_stream().peer_addr().map_err(into_stack_err!(
            StackErrorCode::ServerError,
            "read remote addr failed"
        ))?;
        let req_stream: Box<dyn buckyos_kit::AsyncStream> =
            if let Some(io_dump) = self.io_dump.clone() {
                Box::new(DumpStream::new(
                    stream,
                    io_dump,
                    remote_addr.to_string(),
                    dest_addr.to_string(),
                ))
            } else {
                Box::new(stream)
            };
        let (req_stream, proxy_source_addr) = probe_proxy_protocol_stream_from_trusted_upstream(
            req_stream,
            remote_addr,
            &self.trusted_upstreams,
        )
        .await?;
        let request_source_addr = proxy_source_addr.unwrap_or(remote_addr);
        let device_lookup_ip = request_source_addr.ip();
        let mut request = StreamRequest::new(req_stream, dest_addr);
        request.source_addr = Some(request_source_addr);
        request.conn_source_addr = Some(remote_addr);
        request.real_source_addr = proxy_source_addr;
        request.dest_port = dest_addr.port();
        if let Some(device_info) = self
            .connection_manager
            .as_ref()
            .and_then(|manager| manager.get_device_info_by_source(device_lookup_ip))
        {
            request.source_mac = device_info.mac().map(|v| v.to_string());
            request.source_hostname = device_info.hostname().map(|v| v.to_string());
            request.source_online_secs = Some(device_info.today_online_seconds().to_string());
        }
        let source_online_secs = request.source_online_secs.clone();
        let context = StackStreamContext::from_request(self.stack_id.clone(), &request);
        self.handle_stream(request, context, compose_stat, source_online_secs)
            .await
    }

    async fn handle_handoff_stream(
        &self,
        stream: Box<dyn buckyos_kit::AsyncStream>,
        context: StackStreamContext,
    ) -> StackResult<()> {
        let compose_stat = MutComposedSpeedStat::new();
        let stream = StatStream::new_with_tracker(stream, compose_stat.clone());
        let stream: Box<dyn buckyos_kit::AsyncStream> = if let Some(io_dump) = self.io_dump.clone()
        {
            Box::new(DumpStream::new(
                stream,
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
            Box::new(stream)
        };
        let request = context.create_request(stream);
        self.handle_stream(request, context, compose_stat, None)
            .await
    }

    async fn handle_stream(
        &self,
        request: StreamRequest,
        mut context: StackStreamContext,
        compose_stat: MutComposedSpeedStatRef,
        source_online_secs: Option<String>,
    ) -> StackResult<()> {
        let executor = self.executor.fork();
        let servers = self.env.servers.clone();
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
                            let stream = if limiter.is_some() {
                                let (read_limit, write_limit) =
                                    limiter.as_ref().unwrap().new_limit_session();
                                let limit_stream =
                                    LimitStream::new(stream, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                stream
                            };

                            let server_name = list[1].as_str();
                            // Resolve by compatible trait instead of relying on
                            // HashMap iteration order when one logical server
                            // exposes more than one interface.
                            if let Some(server) = servers.get_http_server(server_name) {
                                hyper_serve_http(stream, server, stream_info.clone())
                                    .await
                                    .map_err(into_stack_err!(
                                        StackErrorCode::ServerError,
                                        "server {server_name}"
                                    ))?;
                            } else if let Some(server) = servers.get_stream_server(server_name) {
                                server
                                    .serve_connection(stream, stream_info.clone())
                                    .await
                                    .map_err(into_stack_err!(
                                        StackErrorCode::ServerError,
                                        "server {server_name}"
                                    ))?;
                            } else if !servers.get_all_servers_by_id(server_name).is_empty() {
                                return Err(stack_err!(
                                    StackErrorCode::InvalidConfig,
                                    "unsupported server type {server_name}"
                                ));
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

fn get_dest_addr(stream: &TcpStream) -> StackResult<SocketAddr> {
    #[cfg(target_os = "linux")]
    {
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let ret = crate::stack::get_socket_opt(
            stream,
            libc::SOL_IPV6,
            libc::IP6T_SO_ORIGINAL_DST,
            &mut addr,
        );
        if ret.is_ok() {
            return crate::stack::sockaddr_to_socket_addr(&addr).map_err(into_stack_err!(
                StackErrorCode::InvalidData,
                "read dest addr failed"
            ));
        }

        let ret =
            crate::stack::get_socket_opt(stream, libc::SOL_IP, libc::SO_ORIGINAL_DST, &mut addr);
        if ret.is_ok() {
            return crate::stack::sockaddr_to_socket_addr(&addr).map_err(into_stack_err!(
                StackErrorCode::InvalidData,
                "read dest addr failed"
            ));
        }
    }

    stream.local_addr().map_err(into_stack_err!(
        StackErrorCode::ServerError,
        "read dest addr failed"
    ))
}

pub struct TcpStack {
    id: String,
    bind_addr: String,
    concurrency: u32,
    connection_manager: Option<ConnectionManagerRef>,
    handler: Arc<RwLock<Arc<TcpConnectionHandler>>>,
    prepare_handler: Arc<RwLock<Option<Arc<TcpConnectionHandler>>>>,
    transparent: bool,
    reuse_address: bool,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl TcpStack {
    pub fn builder() -> TcpStackBuilder {
        TcpStackBuilder {
            id: None,
            bind: None,
            hook_point: None,
            connection_manager: None,
            stack_context: None,
            transparent: false,
            io_dump: None,
            reuse_address: super::DEFAULT_TCP_REUSE_ADDRESS,
            concurrency: normalize_concurrency(DEFAULT_TCP_CONCURRENCY),
            trusted_upstreams: Vec::new(),
            stream_idle_timeout: stream_idle_timeout_from_secs(None),
        }
    }

    async fn create(config: TcpStackBuilder) -> StackResult<Self> {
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
                "handler_env is required"
            ));
        }

        let id = config.id.unwrap();
        let bind_addr = config.bind.unwrap();
        let env = config.stack_context.unwrap();
        let handler = TcpConnectionHandler::create(
            id.clone(),
            config.hook_point.unwrap(),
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
            transparent: config.transparent,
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
        super::set_tcp_reuse_address(&socket, self.reuse_address || self.transparent).map_err(
            into_stack_err!(StackErrorCode::IoError, "set reuse address error"),
        )?;
        #[cfg(target_os = "linux")]
        {
            if self.transparent {
                if !has_root_privileges() {
                    return Err(stack_err!(
                        StackErrorCode::PermissionDenied,
                        "transparent mode requires root privileges"
                    ));
                }
                socket.set_ip_transparent_v4(true).map_err(into_stack_err!(
                    StackErrorCode::IoError,
                    "set ip transparent error"
                ))?;

                if domain == socket2::Domain::IPV4 {
                    set_socket_opt(
                        &socket,
                        libc::SOL_IP,
                        libc::IP_TRANSPARENT,
                        libc::c_int::from(1),
                    )?;
                } else if domain == socket2::Domain::IPV6 {
                    set_socket_opt(
                        &socket,
                        libc::SOL_IPV6,
                        libc::IP_TRANSPARENT,
                        libc::c_int::from(1),
                    )?;
                }
            }
        }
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
                        log::error!("tcp accept semaphore closed: {e}, stop accepting");
                        break;
                    }
                };
                let (stream, remote_addr) = match listener.accept().await {
                    Ok(s) => s,
                    Err(e) => {
                        log::error!("{:?} accept tcp stream failed: {}", sockaddr, e);
                        continue;
                    }
                };
                crate::enable_tcp_nodelay(&stream);

                let dest_addr = match get_dest_addr(&stream) {
                    Ok(addr) => addr,
                    Err(e) => {
                        log::error!("get dest addr failed: {}", e);
                        continue;
                    }
                };
                log::debug!("accept tcp stream from {} to {}", remote_addr, dest_addr);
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
                        .handle_connect(stat_stream, dest_addr, compose_stat)
                        .await
                    {
                        log::error!("handle tcp stream failed: {}", e);
                    }
                });
                if let Some(manager) = &connection_manager {
                    let controller = HandleConnectionController::new(handle);
                    manager.add_connection(ConnectionInfo::new(
                        remote_addr.to_string(),
                        dest_addr.to_string(),
                        StackProtocol::Tcp,
                        speed,
                        controller,
                    ));
                }
            }
        });
        Ok(handle)
    }
}

impl Drop for TcpStack {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.lock().unwrap().take() {
            handle.abort();
        }
    }
}

#[async_trait::async_trait]
impl Stack for TcpStack {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tcp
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
            .downcast_ref::<TcpStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tcp stack config"
            ))?;

        if config.id != self.id {
            return Err(stack_err!(StackErrorCode::InvalidConfig, "id unmatch"));
        }

        if config.bind.to_string() != self.bind_addr {
            return Err(stack_err!(StackErrorCode::BindUnmatched, "bind unmatch"));
        }

        if normalize_concurrency(config.concurrency.unwrap_or(DEFAULT_TCP_CONCURRENCY))
            != self.concurrency
        {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "concurrency unmatch"
            ));
        }

        if config.transparent.unwrap_or(false) != self.transparent {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "transparent unmatch"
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
                let tcp_context = context
                    .as_ref()
                    .as_any()
                    .downcast_ref::<TcpStackContext>()
                    .ok_or(stack_err!(
                        StackErrorCode::InvalidConfig,
                        "invalid tcp stack context"
                    ))?;
                Arc::new(tcp_context.clone())
            }
            None => self.handler.read().unwrap().env.clone(),
        };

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
        let new_handler = TcpConnectionHandler::create(
            self.id.clone(),
            config.hook_point.clone(),
            env,
            self.connection_manager.clone(),
            io_dump,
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
}

#[async_trait::async_trait]
impl StreamStack for TcpStack {
    async fn serve_stream(
        &self,
        stream: Box<dyn buckyos_kit::AsyncStream>,
        context: StackStreamContext,
    ) -> StackResult<()> {
        let handler = self.handler.read().unwrap().clone();
        handler.handle_handoff_stream(stream, context).await
    }
}

pub struct TcpStackBuilder {
    id: Option<String>,
    bind: Option<String>,
    hook_point: Option<ProcessChainConfigs>,
    connection_manager: Option<ConnectionManagerRef>,
    stack_context: Option<Arc<TcpStackContext>>,
    transparent: bool,
    io_dump: Option<IoDumpStackConfig>,
    reuse_address: bool,
    concurrency: u32,
    trusted_upstreams: Vec<String>,
    stream_idle_timeout: std::time::Duration,
}

impl TcpStackBuilder {
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn bind(mut self, bind: impl Into<String>) -> Self {
        self.bind = Some(bind.into());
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

    pub fn transparent(mut self, transparent: bool) -> Self {
        self.transparent = transparent;
        self
    }

    pub fn reuse_address(mut self, reuse_address: bool) -> Self {
        self.reuse_address = reuse_address;
        self
    }

    pub fn concurrency(mut self, concurrency: u32) -> Self {
        self.concurrency = normalize_concurrency(concurrency);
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

    pub fn stack_context(mut self, handler_env: Arc<TcpStackContext>) -> Self {
        self.stack_context = Some(handler_env);
        self
    }

    pub fn io_dump(mut self, io_dump: Option<IoDumpStackConfig>) -> Self {
        self.io_dump = io_dump;
        self
    }

    pub async fn build(self) -> StackResult<TcpStack> {
        let stack = TcpStack::create(self).await?;
        Ok(stack)
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct TcpStackConfig {
    pub id: String,
    pub protocol: StackProtocol,
    pub bind: SocketAddr,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transparent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub concurrency: Option<u32>,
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
    pub hook_point: Vec<ProcessChainConfig>,
}

impl StackConfig for TcpStackConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Tcp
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

pub struct TcpStackFactory {
    connection_manager: ConnectionManagerRef,
}

impl TcpStackFactory {
    pub fn new(connection_manager: ConnectionManagerRef) -> Self {
        Self { connection_manager }
    }
}

#[async_trait::async_trait]
impl StackFactory for TcpStackFactory {
    async fn create(
        &self,
        config: Arc<dyn StackConfig>,
        context: Arc<dyn StackContext>,
    ) -> StackResult<StackRef> {
        let config = config
            .as_ref()
            .as_any()
            .downcast_ref::<TcpStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tcp stack config"
            ))?;
        let handler_env = context
            .as_ref()
            .as_any()
            .downcast_ref::<TcpStackContext>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid tcp stack context"
            ))?;
        let handler_env = Arc::new(handler_env.clone());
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
        let stack = TcpStack::builder()
            .id(config.id.clone())
            .bind(config.bind.to_string())
            .connection_manager(self.connection_manager.clone())
            .transparent(config.transparent.unwrap_or(false))
            .reuse_address(
                config
                    .reuse_address
                    .unwrap_or(super::DEFAULT_TCP_REUSE_ADDRESS),
            )
            .concurrency(config.concurrency.unwrap_or(DEFAULT_TCP_CONCURRENCY))
            .trusted_upstreams(config.trusted_upstreams.clone())
            .stream_idle_timeout(stream_idle_timeout_from_secs(config.stream_idle_timeout))
            .hook_point(config.hook_point.clone())
            .stack_context(handler_env)
            .io_dump(io_dump)
            .build()
            .await?;
        Ok(Arc::new(stack))
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "tcp_stack_tests.rs"]
mod tests;
