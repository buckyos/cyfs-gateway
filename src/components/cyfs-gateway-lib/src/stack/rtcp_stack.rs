use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use buckyos_kit::AsyncStream;
use cyfs_process_chain::{
    CollectionValue, CommandControl, MemoryMapCollection, ProcessChainLibExecutor,
};
use name_client::{DidDocType, IdentityMaterial, IdentityRoots, IdentityUsage};
use name_lib::{
    DID, DIDDocumentTrait, DeviceDocument, EncodedDocument, encode_ed25519_pkcs8_sk_to_pk,
    get_x_from_jwk, load_raw_private_key,
};
use serde::{Deserialize, Serialize};
use buckyos_io::{LimitStream, StatStream};
use tokio::task::JoinHandle;
use url::Url;

use crate::forward::ForwardPlan;
use crate::global_process_chains::{
    GlobalProcessChainsRef, create_process_chain_executor, execute_chain,
};
use crate::rtcp::{
    AsyncStreamWithDatagram, RTcpTunnelDatagramClient, validate_rtcp_hostname_form_did,
};
use crate::stack::limiter::Limiter;
use crate::stack::{
    connect_timeout_from_secs, datagram_forward, datagram_forward_group, get_limit_info,
    get_source_addr_from_req_env, insert_req_source_addr_group, probe_proxy_protocol_stream,
    stream_forward, stream_forward_group, stream_idle_timeout_from_secs,
};
use crate::tunnel_url_status::{
    TunnelProbeOptions, TunnelUrlProber, TunnelUrlProberRef, TunnelUrlState, TunnelUrlStatus,
    TunnelUrlStatusSource, normalize_tunnel_url,
};
use crate::{
    ConnectionInfo, ConnectionManagerRef, DatagramInfo, DumpStream, GlobalCollectionManagerRef,
    HandleConnectionController, IoDumpStackConfig, ProcessChainExternalsRef, LimiterManagerRef,
    MutComposedSpeedStat, MutComposedSpeedStatRef, ProcessChainConfigs, RTcp, RTcpListener,
    RtcpInboundAdmissionConfig, RtcpLimitsConfig, RtcpLivenessConfig, RtcpPeerIdentityConfig,
    RtcpSecurityConfig, Server, ServerManagerRef, Stack, StackConfig, StackContext, StackErrorCode,
    StackFactory, StackProtocol, StackRef, StackResult, StatManagerRef, StreamInfo, TunnelBox,
    TunnelBuilder, TunnelEndpoint, TunnelError, TunnelManager, TunnelResult,
    create_io_dump_stack_config, get_external_commands, get_stat_info, has_scheme,
    hyper_serve_http, into_stack_err, stack_err,
};

#[derive(Clone)]
pub struct RtcpStackContext {
    pub servers: ServerManagerRef,
    pub tunnel_manager: TunnelManager,
    pub limiter_manager: LimiterManagerRef,
    pub stat_manager: StatManagerRef,
    pub global_process_chains: Option<GlobalProcessChainsRef>,
    pub global_collection_manager: Option<GlobalCollectionManagerRef>,
    /// Shared command registry. The field name is retained for existing struct literals.
    pub js_externals: Option<ProcessChainExternalsRef>,
}

impl RtcpStackContext {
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
        }
    }
}

impl StackContext for RtcpStackContext {
    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Rtcp
    }
}

struct RtcpConnectionHandler {
    env: Arc<RtcpStackContext>,
    executor: ProcessChainLibExecutor,
    on_new_tunnel_executor: Option<ProcessChainLibExecutor>,
    connection_manager: Option<ConnectionManagerRef>,
    io_dump: Option<IoDumpStackConfig>,
    max_datagram_bytes: usize,
    stream_idle_timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
}

impl RtcpConnectionHandler {
    async fn create(
        hook_point: ProcessChainConfigs,
        on_new_tunnel_hook_point: Option<ProcessChainConfigs>,
        env: Arc<RtcpStackContext>,
        connection_manager: Option<ConnectionManagerRef>,
        io_dump: Option<IoDumpStackConfig>,
        stream_idle_timeout: std::time::Duration,
        connect_timeout: std::time::Duration,
    ) -> StackResult<Self> {
        Self::create_with_max_datagram(
            hook_point,
            on_new_tunnel_hook_point,
            env,
            connection_manager,
            io_dump,
            crate::rtcp::MAX_RTCP_DATAGRAM_BYTES,
            stream_idle_timeout,
            connect_timeout,
        )
        .await
    }

    async fn create_with_max_datagram(
        hook_point: ProcessChainConfigs,
        on_new_tunnel_hook_point: Option<ProcessChainConfigs>,
        env: Arc<RtcpStackContext>,
        connection_manager: Option<ConnectionManagerRef>,
        io_dump: Option<IoDumpStackConfig>,
        max_datagram_bytes: usize,
        stream_idle_timeout: std::time::Duration,
        connect_timeout: std::time::Duration,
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
        let on_new_tunnel_executor =
            if let Some(on_new_tunnel_hook_point) = on_new_tunnel_hook_point {
                let (executor, _) = create_process_chain_executor(
                    &on_new_tunnel_hook_point,
                    env.global_process_chains.clone(),
                    env.global_collection_manager.clone(),
                    Some(get_external_commands(Arc::downgrade(&env.servers))),
                    env.externals().clone(),
                )
                .await
                .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
                Some(executor)
            } else {
                None
            };
        Ok(Self {
            env,
            executor,
            on_new_tunnel_executor,
            connection_manager,
            io_dump,
            max_datagram_bytes,
            stream_idle_timeout,
            connect_timeout,
        })
    }

    async fn rebuild_with_hook_point(
        &self,
        hook_point: ProcessChainConfigs,
        on_new_tunnel_hook_point: Option<ProcessChainConfigs>,
        env: Arc<RtcpStackContext>,
        io_dump: Option<IoDumpStackConfig>,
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
        let on_new_tunnel_executor =
            if let Some(on_new_tunnel_hook_point) = on_new_tunnel_hook_point {
                let (executor, _) = create_process_chain_executor(
                    &on_new_tunnel_hook_point,
                    env.global_process_chains.clone(),
                    env.global_collection_manager.clone(),
                    Some(get_external_commands(Arc::downgrade(&env.servers))),
                    env.externals().clone(),
                )
                .await
                .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
                Some(executor)
            } else {
                None
            };
        Ok(Self {
            env,
            executor,
            on_new_tunnel_executor,
            connection_manager: self.connection_manager.clone(),
            io_dump,
            max_datagram_bytes: self.max_datagram_bytes,
            stream_idle_timeout: self.stream_idle_timeout,
            connect_timeout: self.connect_timeout,
        })
    }

    async fn handle_new_tunnel(
        &self,
        endpoint: TunnelEndpoint,
        source_addr: SocketAddr,
        source_device_info: Option<crate::RTcpSourceDeviceInfo>,
    ) -> StackResult<()> {
        let Some(executor) = self.on_new_tunnel_executor.as_ref() else {
            return Ok(());
        };

        let executor = executor.fork();
        let map = MemoryMapCollection::new_ref();
        map.insert("protocol", CollectionValue::String("rtcp".to_string()))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_addr",
            CollectionValue::String(source_addr.to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        insert_req_source_addr_group(&map, "conn_source_", source_addr).await?;
        map.insert(
            "source_device_id",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        // The RTCP handshake authenticated this DID; expose it as the trusted
        // origin identity plus the current effective identity alias.
        map.insert(
            "real_source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        if let Some(canonical_device_id) = endpoint.canonical_device_id.as_ref() {
            map.insert(
                "source_canonical_device_id",
                CollectionValue::String(canonical_device_id.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(identity_trust) = endpoint.identity_trust.as_ref() {
            map.insert(
                "source_identity_trust",
                CollectionValue::String(identity_trust.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(zone_relation) = endpoint.zone_relation.as_ref() {
            map.insert(
                "source_zone_relation",
                CollectionValue::String(zone_relation.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(source_device_info) = source_device_info {
            if let Some(device_name) = source_device_info.name {
                map.insert("source_device_name", CollectionValue::String(device_name))
                    .await
                    .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            if let Some(device_owner) = source_device_info.owner {
                map.insert("source_device_owner", CollectionValue::String(device_owner))
                    .await
                    .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            if let Some(zone_did) = source_device_info.zone_did {
                map.insert("source_zone_did", CollectionValue::String(zone_did))
                    .await
                    .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            if let Some(device_doc_jwt) = source_device_info.device_doc_jwt {
                map.insert(
                    "source_device_doc_jwt",
                    CollectionValue::String(device_doc_jwt),
                )
                .await
                .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
        }

        let ret = execute_chain(executor, map)
            .await
            .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        if ret.is_control() && (ret.is_drop() || ret.is_reject()) {
            return Err(stack_err!(
                StackErrorCode::PermissionDenied,
                "rtcp tunnel rejected by process_chain, source_device_id={}, source_addr={}",
                endpoint.device_id,
                source_addr
            ));
        }

        Ok(())
    }

    async fn handle_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        protocol: String,
        dest_host: Option<String>,
        dest_port: u16,
        path: String,
        endpoint: TunnelEndpoint,
        stat: MutComposedSpeedStatRef,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> StackResult<()> {
        let executor = self.executor.fork();
        let servers = self.env.servers.clone();
        let (stream, proxy_source_addr) = probe_proxy_protocol_stream(stream).await?;
        let request_source_addr = proxy_source_addr.unwrap_or(remote_addr);
        let device_lookup_ip = request_source_addr.ip();
        let device_info = self
            .connection_manager
            .as_ref()
            .and_then(|manager| manager.get_device_info_by_source(device_lookup_ip));
        let remote_addr_str = remote_addr.to_string();
        let request_source_addr_str = request_source_addr.to_string();
        let dest_host = dest_host.unwrap_or_default();
        let map = MemoryMapCollection::new_ref();
        map.insert(
            "source_device_id",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        // The RTCP handshake authenticated this DID; expose it as the trusted
        // origin identity plus the current effective identity alias.
        map.insert(
            "real_source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        if let Some(canonical_device_id) = endpoint.canonical_device_id.as_ref() {
            map.insert(
                "source_canonical_device_id",
                CollectionValue::String(canonical_device_id.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(identity_trust) = endpoint.identity_trust.as_ref() {
            map.insert(
                "source_identity_trust",
                CollectionValue::String(identity_trust.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(zone_relation) = endpoint.zone_relation.as_ref() {
            map.insert(
                "source_zone_relation",
                CollectionValue::String(zone_relation.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        map.insert(
            "source_addr",
            CollectionValue::String(request_source_addr_str.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_ip",
            CollectionValue::String(request_source_addr.ip().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_port",
            CollectionValue::String(request_source_addr.port().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        insert_req_source_addr_group(&map, "conn_source_", remote_addr).await?;
        if let Some(proxy_source_addr) = proxy_source_addr {
            insert_req_source_addr_group(&map, "real_source_", proxy_source_addr).await?;
        }
        map.insert("dest_addr", CollectionValue::String(local_addr.to_string()))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "dest_ip",
            CollectionValue::String(local_addr.ip().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("dest_port", CollectionValue::String(dest_port.to_string()))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("dest_host", CollectionValue::String(dest_host))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("protocol", CollectionValue::String(protocol))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "stream_purpose",
            CollectionValue::String("stream".to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("path", CollectionValue::String(path))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        if let Some(device_info) = device_info.as_ref() {
            if let Some(mac) = device_info.mac() {
                map.insert("source_mac", CollectionValue::String(mac.to_string()))
                    .await
                    .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            if let Some(host_name) = device_info.hostname() {
                map.insert(
                    "source_hostname",
                    CollectionValue::String(host_name.to_string()),
                )
                .await
                .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            map.insert(
                "source_online_secs",
                CollectionValue::String(device_info.today_online_seconds().to_string()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        let global_env = executor.global_env().clone();
        let ret = execute_chain(executor, map)
            .await
            .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        let conn_src_addr = Some(remote_addr_str.clone());
        let mut real_src_addr = get_source_addr_from_req_env(&global_env)
            .await
            .and_then(|addr| addr.parse::<SocketAddr>().ok().map(|_| addr));
        if real_src_addr.is_none() {
            real_src_addr = proxy_source_addr.map(|addr| addr.to_string());
        }
        let stream_info = StreamInfo::with_addrs(conn_src_addr, real_src_addr)
            .with_dst_addr(Some(local_addr.to_string()))
            .with_source_device(
                Some(endpoint.device_id.clone()),
                endpoint.identity_trust.clone(),
            )
            .with_device_info(
                device_info
                    .as_ref()
                    .and_then(|v| v.mac().map(|m| m.to_string())),
                device_info
                    .as_ref()
                    .and_then(|v| v.hostname().map(|h| h.to_string())),
                device_info
                    .as_ref()
                    .map(|v| v.today_online_seconds().to_string()),
            );
        if ret.is_control() {
            if ret.is_drop() {
                return Ok(());
            } else if ret.is_reject() {
                return Ok(());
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
                    stat.set_external_stats(speed_groups);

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
                                self.connect_timeout,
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
                                self.connect_timeout,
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
                            if let Some(server) = servers.get_server(server_name) {
                                match server {
                                    Server::Http(server) => {
                                        hyper_serve_http(stream, server, stream_info.clone())
                                            .await
                                            .map_err(into_stack_err!(
                                                StackErrorCode::ServerError,
                                                "server {server_name}"
                                            ))?;
                                    }
                                    Server::Stream(server) => {
                                        server
                                            .serve_connection(stream, stream_info.clone())
                                            .await
                                            .map_err(into_stack_err!(
                                                StackErrorCode::ServerError,
                                                "server {server_name}"
                                            ))?;
                                    }
                                    _ => {
                                        return Err(stack_err!(
                                            StackErrorCode::InvalidConfig,
                                            "unsupported server type {server_name}"
                                        ));
                                    }
                                }
                            }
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

    async fn handle_datagram(
        &self,
        datagram: Box<dyn AsyncStream>,
        protocol: String,
        dest_host: Option<String>,
        dest_port: u16,
        path: String,
        endpoint: TunnelEndpoint,
        stat: MutComposedSpeedStatRef,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> StackResult<()> {
        let executor = self.executor.fork();
        let servers = self.env.servers.clone();
        let remote_ip = remote_addr.ip();
        let device_info = self
            .connection_manager
            .as_ref()
            .and_then(|manager| manager.get_device_info_by_source(remote_ip));
        let dest_host = dest_host.unwrap_or_default();
        let map = MemoryMapCollection::new_ref();
        map.insert(
            "source_device_id",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        // The RTCP handshake authenticated this DID; expose it as the trusted
        // origin identity plus the current effective identity alias.
        map.insert(
            "real_source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_did",
            CollectionValue::String(endpoint.device_id.clone()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        if let Some(canonical_device_id) = endpoint.canonical_device_id.as_ref() {
            map.insert(
                "source_canonical_device_id",
                CollectionValue::String(canonical_device_id.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(identity_trust) = endpoint.identity_trust.as_ref() {
            map.insert(
                "source_identity_trust",
                CollectionValue::String(identity_trust.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        if let Some(zone_relation) = endpoint.zone_relation.as_ref() {
            map.insert(
                "source_zone_relation",
                CollectionValue::String(zone_relation.clone()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        map.insert(
            "source_addr",
            CollectionValue::String(remote_addr.to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_ip",
            CollectionValue::String(remote_addr.ip().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_port",
            CollectionValue::String(remote_addr.port().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        insert_req_source_addr_group(&map, "conn_source_", remote_addr).await?;
        map.insert("dest_addr", CollectionValue::String(local_addr.to_string()))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "dest_ip",
            CollectionValue::String(local_addr.ip().to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("dest_port", CollectionValue::String(dest_port.to_string()))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("dest_host", CollectionValue::String(dest_host))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("protocol", CollectionValue::String(protocol))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "stream_purpose",
            CollectionValue::String("datagram".to_string()),
        )
        .await
        .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        map.insert("path", CollectionValue::String(path))
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        if let Some(device_info) = device_info.as_ref() {
            if let Some(mac) = device_info.mac() {
                map.insert("source_mac", CollectionValue::String(mac.to_string()))
                    .await
                    .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            if let Some(host_name) = device_info.hostname() {
                map.insert(
                    "source_hostname",
                    CollectionValue::String(host_name.to_string()),
                )
                .await
                .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
            }
            map.insert(
                "source_online_secs",
                CollectionValue::String(device_info.today_online_seconds().to_string()),
            )
            .await
            .map_err(|e| stack_err!(StackErrorCode::ProcessChainError, "{e}"))?;
        }
        let global_env = executor.global_env().clone();
        let ret = execute_chain(executor, map)
            .await
            .map_err(into_stack_err!(StackErrorCode::ProcessChainError))?;
        if ret.is_control() {
            if ret.is_drop() {
                return Ok(());
            } else if ret.is_reject() {
                return Ok(());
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
                    stat.set_external_stats(speed_groups);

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
                                    LimitStream::new(datagram, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                datagram
                            };
                            let datagram_stream =
                                Box::new(RTcpTunnelDatagramClient::new_with_limit(
                                    stream,
                                    self.max_datagram_bytes,
                                ));
                            datagram_forward(
                                datagram_stream,
                                target,
                                &self.env.tunnel_manager,
                                self.stream_idle_timeout,
                                self.connect_timeout,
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
                                    LimitStream::new(datagram, read_limit, write_limit);
                                Box::new(limit_stream)
                            } else {
                                datagram
                            };
                            let datagram_stream =
                                Box::new(RTcpTunnelDatagramClient::new_with_limit(
                                    stream,
                                    self.max_datagram_bytes,
                                ));
                            datagram_forward_group(
                                datagram_stream,
                                &plan,
                                &self.env.tunnel_manager,
                                self.stream_idle_timeout,
                                self.connect_timeout,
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
                            if let Some(server) = servers.get_server(server_name) {
                                match server {
                                    Server::Datagram(server) => {
                                        let stream = if limiter.is_some() {
                                            let (read_limit, write_limit) =
                                                limiter.as_ref().unwrap().new_limit_session();
                                            let limit_stream =
                                                LimitStream::new(datagram, read_limit, write_limit);
                                            Box::new(limit_stream)
                                        } else {
                                            datagram
                                        };
                                        let datagram_stream =
                                            AsyncStreamWithDatagram::new_with_limit(
                                                stream,
                                                self.max_datagram_bytes,
                                            );
                                        let mut buf = vec![0; self.max_datagram_bytes];
                                        loop {
                                            let len = datagram_stream
                                                .recv_datagram(&mut buf)
                                                .await
                                                .map_err(into_stack_err!(
                                                    StackErrorCode::IoError,
                                                    "recv datagram error"
                                                ))?;
                                            let resp = server
                                                .serve_datagram(
                                                    &buf[..len],
                                                    DatagramInfo::new(Some(
                                                        remote_addr.to_string(),
                                                    ))
                                                    .with_dst_addr(Some(local_addr.to_string()))
                                                    .with_device_info(
                                                        device_info.as_ref().and_then(|v| {
                                                            v.mac().map(|m| m.to_string())
                                                        }),
                                                        device_info.as_ref().and_then(|v| {
                                                            v.hostname().map(|h| h.to_string())
                                                        }),
                                                        device_info.as_ref().map(|v| {
                                                            v.today_online_seconds().to_string()
                                                        }),
                                                    ),
                                                )
                                                .await
                                                .map_err(into_stack_err!(
                                                    StackErrorCode::ServerError,
                                                    "serve datagram error"
                                                ))?;
                                            datagram_stream
                                                .send_datagram(resp.as_slice())
                                                .await
                                                .map_err(into_stack_err!(
                                                    StackErrorCode::IoError,
                                                    "send datagram error"
                                                ))?;
                                        }
                                    }
                                    _ => {
                                        return Err(stack_err!(
                                            StackErrorCode::InvalidConfig,
                                            "unsupported server type {server_name}"
                                        ));
                                    }
                                }
                            }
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

struct Listener {
    bind_addr: String,
    connection_manager: Option<ConnectionManagerRef>,
    handler: Arc<RwLock<Arc<RtcpConnectionHandler>>>,
}

impl Listener {
    pub fn new(
        bind_addr: String,
        connection_manager: Option<ConnectionManagerRef>,
        handler: Arc<RwLock<Arc<RtcpConnectionHandler>>>,
    ) -> Self {
        Self {
            bind_addr,
            connection_manager,
            handler,
        }
    }
}

#[async_trait::async_trait]
impl RTcpListener for Listener {
    async fn on_new_tunnel(
        &self,
        endpoint: TunnelEndpoint,
        source_addr: SocketAddr,
        source_device_info: Option<crate::RTcpSourceDeviceInfo>,
    ) -> TunnelResult<()> {
        let handler_snapshot = {
            let handler = self.handler.read().unwrap();
            handler.clone()
        };
        handler_snapshot
            .handle_new_tunnel(endpoint, source_addr, source_device_info)
            .await
            .map_err(|e| TunnelError::ReasonError(format!("rtcp on_new_tunnel rejected: {}", e)))
    }

    async fn on_new_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        dest_host: Option<String>,
        dest_port: u16,
        endpoint: TunnelEndpoint,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        let (protocol, dest_host, dest_port, path) = if dest_port == 0 {
            if dest_host.is_none() {
                let msg = format!("dest_host and dest_port can not be empty {:?}", endpoint);
                log::error!("{}", msg);
                return Err(TunnelError::ReasonError(msg));
            }
            let dest_host = dest_host.unwrap();
            if !has_scheme(dest_host.as_str()) {
                let msg = format!("invalid url {}", dest_host);
                log::error!("{}", msg);
                return Err(TunnelError::ReasonError(msg));
            };
            let url = Url::parse(dest_host.as_str()).map_err(|e| {
                let msg = format!("invalid url {}", dest_host);
                log::error!("{}", msg);
                TunnelError::UrlParseError(dest_host.clone(), format!("{}", e))
            })?;
            if url.port().is_none() {
                return Err(TunnelError::UrlParseError(
                    dest_host,
                    "The port must be include".to_string(),
                ));
            }
            let scheme = url.scheme();
            let dest_host = url.host_str().map(|s| s.to_string());
            let dest_port = url.port().unwrap();
            let path = url.path();
            let path = if path == "/" {
                String::from("")
            } else {
                path.to_string()
            };
            (scheme.to_string(), dest_host, dest_port, path)
        } else {
            ("tcp".to_string(), dest_host, dest_port, "".to_string())
        };

        let handler_snapshot = {
            let handler = self.handler.read().unwrap();
            handler.clone()
        };
        let remote_addr_str = remote_addr.to_string();
        let local_addr_str = local_addr.to_string();
        let stream: Box<dyn AsyncStream> = if let Some(io_dump) = handler_snapshot.io_dump.clone() {
            Box::new(DumpStream::new(
                stream,
                io_dump,
                remote_addr_str.clone(),
                local_addr_str.clone(),
            ))
        } else {
            stream
        };
        let stat = MutComposedSpeedStat::new();
        let stat_stream = Box::new(StatStream::new_with_tracker(stream, stat.clone()));

        let speed = stat_stream.get_speed_stat();
        let peer_device_id = endpoint.device_id.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = handler_snapshot
                .handle_stream(
                    stat_stream,
                    protocol,
                    dest_host,
                    dest_port,
                    path,
                    endpoint,
                    stat,
                    remote_addr,
                    local_addr,
                )
                .await
            {
                error!("on_new_stream error: {}", e);
            }
        });
        if let Some(manager) = &self.connection_manager {
            let controller = HandleConnectionController::new(handle);
            manager.add_connection(
                ConnectionInfo::new(
                    remote_addr.to_string(),
                    local_addr.to_string(),
                    StackProtocol::Rtcp,
                    speed,
                    controller,
                )
                .with_stream_target(Some(peer_device_id), dest_port),
            )
        }
        Ok(())
    }

    async fn on_new_datagram(
        &self,
        stream: Box<dyn AsyncStream>,
        dest_host: Option<String>,
        dest_port: u16,
        endpoint: TunnelEndpoint,
        remote_addr: SocketAddr,
        local_addr: SocketAddr,
    ) -> TunnelResult<()> {
        let (protocol, dest_host, dest_port, path) = if dest_port == 0 {
            if dest_host.is_none() {
                let msg = format!("dest_host and dest_port can not be empty {:?}", endpoint);
                log::error!("{}", msg);
                return Err(TunnelError::ReasonError(msg));
            }
            let dest_host = dest_host.unwrap();
            if !has_scheme(dest_host.as_str()) {
                let msg = format!("invalid url {}", dest_host);
                log::error!("{}", msg);
                return Err(TunnelError::ReasonError(msg));
            };
            let url = Url::parse(dest_host.as_str()).map_err(|e| {
                let msg = format!("invalid url {}", dest_host);
                log::error!("{}", msg);
                TunnelError::UrlParseError(dest_host.clone(), format!("{}", e))
            })?;
            if url.port().is_none() {
                return Err(TunnelError::UrlParseError(
                    dest_host,
                    "The port must be include".to_string(),
                ));
            }
            let scheme = url.scheme();
            let dest_host = url.host_str().map(|s| s.to_string());
            let dest_port = url.port().unwrap();
            let path = url.path();
            let path = if path == "/" {
                String::from("")
            } else {
                path.to_string()
            };
            (scheme.to_string(), dest_host, dest_port, path)
        } else {
            ("udp".to_string(), dest_host, dest_port, "".to_string())
        };

        let handler_snapshot = {
            let handler = self.handler.read().unwrap();
            handler.clone()
        };
        let remote_addr_str = remote_addr.to_string();
        let local_addr_str = local_addr.to_string();
        let stream: Box<dyn AsyncStream> = if let Some(io_dump) = handler_snapshot.io_dump.clone() {
            Box::new(DumpStream::new(
                stream,
                io_dump,
                remote_addr_str.clone(),
                local_addr_str.clone(),
            ))
        } else {
            stream
        };
        let stat = MutComposedSpeedStat::new();
        let stat_stream = Box::new(StatStream::new_with_tracker(stream, stat.clone()));

        let speed = stat_stream.get_speed_stat();
        let handle = tokio::spawn(async move {
            if let Err(e) = handler_snapshot
                .handle_datagram(
                    stat_stream,
                    protocol,
                    dest_host,
                    dest_port,
                    path,
                    endpoint,
                    stat,
                    remote_addr,
                    local_addr,
                )
                .await
            {
                error!("on_new_stream error: {}", e);
            }
        });

        if let Some(manager) = &self.connection_manager {
            let controller = HandleConnectionController::new(handle);
            manager.add_connection(ConnectionInfo::new(
                remote_addr.to_string(),
                local_addr.to_string(),
                StackProtocol::Rtcp,
                speed,
                controller,
            ))
        }
        Ok(())
    }
}

struct RtcpTunnelBuilder {
    rtcp: Arc<RTcp>,
    prober: Arc<RtcpUrlProber>,
}

impl RtcpTunnelBuilder {
    pub fn new(rtcp: Arc<RTcp>) -> Self {
        let prober = Arc::new(RtcpUrlProber { rtcp: rtcp.clone() });
        RtcpTunnelBuilder { rtcp, prober }
    }
}

#[async_trait::async_trait]
impl TunnelBuilder for RtcpTunnelBuilder {
    async fn create_tunnel(
        &self,
        tunnel_stack_id: Option<&str>,
    ) -> TunnelResult<Box<dyn TunnelBox>> {
        self.rtcp.create_tunnel(tunnel_stack_id).await
    }

    fn url_prober(&self) -> Option<TunnelUrlProberRef> {
        Some(self.prober.clone())
    }
}

struct RtcpUrlProber {
    rtcp: Arc<RTcp>,
}

#[async_trait::async_trait]
impl TunnelUrlProber for RtcpUrlProber {
    async fn probe_url(
        &self,
        url: &Url,
        options: &TunnelProbeOptions,
    ) -> TunnelResult<TunnelUrlStatus> {
        self.rtcp.probe_url(url, options).await
    }
}

pub struct RtcpStack {
    id: String,
    bind_addr: String,
    device_id: String,
    device_public_key: String,
    keep_tunnel: Mutex<Vec<String>>,
    liveness: RtcpLivenessConfig,
    security: RtcpSecurityConfig,
    reuse_address: bool,
    rtcp: Mutex<Option<RTcp>>,
    rtcp_ref: Mutex<Option<Arc<RTcp>>>,
    connection_manager: Option<ConnectionManagerRef>,
    tunnel_manager: TunnelManager,
    handler: Arc<RwLock<Arc<RtcpConnectionHandler>>>,
    prepare_handler: Arc<RwLock<Option<Arc<RtcpConnectionHandler>>>>,
    prepare_keep_tunnel: Mutex<Option<Vec<String>>>,
    keep_tunnel_update_lock: tokio::sync::Mutex<()>,
    keep_tunnel_tasks: Mutex<HashMap<String, KeepTunnelTask>>,
    registered_tunnel_builder: Mutex<Option<Arc<dyn TunnelBuilder>>>,
}

struct KeepTunnelTask {
    handle: JoinHandle<()>,
    tunnel_manager: TunnelManager,
    tunnel_url: Url,
}

impl Drop for RtcpStack {
    fn drop(&mut self) {
        if let Some(builder) = self.registered_tunnel_builder.get_mut().unwrap().take() {
            self.tunnel_manager
                .remove_owned_tunnel_builder("rtcp", &self.id, &builder);
            self.tunnel_manager
                .remove_owned_tunnel_builder("rudp", &self.id, &builder);
        }
        for task in self
            .keep_tunnel_tasks
            .get_mut()
            .unwrap()
            .drain()
            .map(|(_, task)| task)
        {
            let KeepTunnelTask {
                handle: task_handle,
                tunnel_manager,
                tunnel_url,
            } = task;
            task_handle.abort();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let cleanup_tunnel_manager = tunnel_manager.clone();
                let cleanup_tunnel_url = tunnel_url.clone();
                handle.spawn(async move {
                    let _ = task_handle.await;
                    cleanup_tunnel_manager
                        .unpin_tunnel_url(&cleanup_tunnel_url)
                        .await;
                });
            } else {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => {
                        runtime.block_on(tunnel_manager.unpin_tunnel_url(&tunnel_url));
                    }
                    Err(error) => warn!(
                        "RTCP keep tunnel {} dropped without a Tokio runtime; URL pin release failed: {}",
                        tunnel_url, error
                    ),
                }
            }
        }
    }
}

fn load_device_config_from_path(
    content: &str,
    path: &str,
    public_key: &str,
    expected_did: Option<&DID>,
) -> StackResult<(DeviceDocument, Option<String>)> {
    if let Ok(device_config) = serde_json::from_str::<DeviceDocument>(content) {
        validate_device_config_identity(&device_config, path, public_key, expected_did)?;
        return Ok((device_config, None));
    }

    let jwt = content.trim();
    let device_config = DeviceDocument::decode(&EncodedDocument::Jwt(jwt.to_string()), None)
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "parse device config jwt {} failed",
            path
        ))?;
    validate_device_config_identity(&device_config, path, public_key, expected_did)?;
    Ok((device_config, Some(jwt.to_string())))
}

fn validate_device_config_identity(
    device_config: &DeviceDocument,
    source: &str,
    public_key: &str,
    expected_did: Option<&DID>,
) -> StackResult<()> {
    let auth_key = device_config
        .get_key_by_scope("authentication")
        .map(|(_, _, jwk)| jwk)
        .or_else(|| device_config.get_default_key())
        .ok_or(stack_err!(
            StackErrorCode::InvalidConfig,
            "device config {} has no authentication key",
            source
        ))?;
    let x_of_auth_key = get_x_from_jwk(&auth_key).map_err(into_stack_err!(
        StackErrorCode::InvalidConfig,
        "device config {} has no auth key",
        source
    ))?;
    if x_of_auth_key != public_key {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "device config {} public key not match",
            source
        ));
    }

    if let Some(expected_did) = expected_did
        && &device_config.id != expected_did
    {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "device config {} id {} does not match configured identity {}",
            source,
            device_config.id.to_string(),
            expected_did.to_string()
        ));
    }

    Ok(())
}

struct RtcpIdentityMaterial {
    device_config: DeviceDocument,
    device_doc_jwt: Option<String>,
    private_key: [u8; 48],
    public_key: String,
}

fn normalize_device_doc_jwt(value: &str) -> StackResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "device_doc_jwt is empty"
        ));
    }
    Ok(value.to_string())
}

// buckyos 节点(node_daemon/make_config)落盘的设备文档 JWT 文件名;
// name-client IdentityRoots 的约定名是 device.jwt,两者都要探测。
const BUCKYOS_DEVICE_DOC_JWT_FILE_NAME: &str = "device_doc.jwt";

// 逻辑名(非 did:dev)的 rtcp stack 必须持有 owner 签名的 device doc jwt
// 才能向对端证明身份,但 boot_gateway.yaml 等 legacy 配置的
// device_config_path 指向的是未签名的 did.json。buckyos 的身份布局把
// owner 签名的 device_doc.jwt 写在同一目录,这里按约定探测并采用它,
// 避免要求所有存量配置改写。探测失败只告警不报错:did:dev 栈不需要
// jwt,逻辑名栈随后会被 require_device_doc_jwt_for_logical_did 拦下。
fn probe_sibling_device_doc_jwt(
    device_config_path: &Path,
    public_key: &str,
    expected_did: &DID,
) -> Option<(DeviceDocument, String)> {
    let dir = device_config_path.parent()?;
    for file_name in [BUCKYOS_DEVICE_DOC_JWT_FILE_NAME, "device.jwt"] {
        let candidate = dir.join(file_name);
        if !candidate.exists() {
            continue;
        }
        let content = match std::fs::read_to_string(candidate.as_path()) {
            Ok(content) => content,
            Err(e) => {
                warn!(
                    "read sibling device doc jwt {} failed: {}",
                    candidate.display(),
                    e
                );
                continue;
            }
        };
        match load_device_config_from_path(
            content.as_str(),
            candidate.to_string_lossy().as_ref(),
            public_key,
            Some(expected_did),
        ) {
            Ok((device_config, Some(jwt))) => {
                info!(
                    "loaded device doc jwt for {} from {}",
                    expected_did.to_string(),
                    candidate.display()
                );
                return Some((device_config, jwt));
            }
            Ok((_, None)) => {
                warn!(
                    "sibling device doc {} is not a jwt, ignored",
                    candidate.display()
                );
            }
            Err(e) => {
                warn!(
                    "sibling device doc jwt {} rejected: {}",
                    candidate.display(),
                    e
                );
            }
        }
    }
    None
}

fn require_device_doc_jwt_for_logical_did(
    device_config: &DeviceDocument,
    device_doc_jwt: Option<&String>,
) -> StackResult<()> {
    if device_config.id.method == "dev" {
        return Ok(());
    }

    if device_doc_jwt
        .map(|jwt| !jwt.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok(());
    }

    Err(stack_err!(
        StackErrorCode::InvalidConfig,
        "rtcp stack did {} is not did:dev; device_doc_jwt is required",
        device_config.id.to_string()
    ))
}

fn apply_explicit_device_doc_jwt(
    mut material: RtcpIdentityMaterial,
    device_doc_jwt: Option<&str>,
) -> StackResult<RtcpIdentityMaterial> {
    if let Some(device_doc_jwt) = device_doc_jwt {
        let device_doc_jwt = normalize_device_doc_jwt(device_doc_jwt)?;
        let (device_config, loaded_device_doc_jwt) = load_device_config_from_path(
            device_doc_jwt.as_str(),
            "device_doc_jwt",
            &material.public_key,
            Some(&material.device_config.id),
        )?;
        material.device_config = device_config;
        material.device_doc_jwt = loaded_device_doc_jwt;
    }

    require_device_doc_jwt_for_logical_did(
        &material.device_config,
        material.device_doc_jwt.as_ref(),
    )?;
    Ok(material)
}

fn build_rtcp_identity_roots(
    identity_manager: Option<&RtcpIdentityManagerConfig>,
) -> StackResult<IdentityRoots> {
    let mut roots = IdentityRoots::from_env_or_buckyos_root().map_err(|e| {
        stack_err!(
            StackErrorCode::InvalidConfig,
            "load identity manager roots failed: {}",
            e
        )
    })?;
    if let Some(identity_manager) = identity_manager {
        if let Some(public_root_path) = identity_manager.public_root_path.as_ref() {
            roots.public_root = PathBuf::from(public_root_path);
        }
        if let Some(security_root_path) = identity_manager.security_root_path.as_ref() {
            roots.security_root = PathBuf::from(security_root_path);
        }
    }
    Ok(roots)
}

fn require_rtcp_hostname_form_did(did: &DID, context: &str) -> StackResult<()> {
    if let Err(e) = validate_rtcp_hostname_form_did(did, context) {
        return Err(stack_err!(StackErrorCode::InvalidConfig, "{}", e));
    }
    Ok(())
}

fn require_rtcp_identity_material_hostname_form(
    material: RtcpIdentityMaterial,
) -> StackResult<RtcpIdentityMaterial> {
    require_rtcp_hostname_form_did(&material.device_config.id, "rtcp identity")?;
    Ok(material)
}

fn has_legacy_rtcp_identity_config(config: &RtcpStackConfig) -> bool {
    config.key_path.is_some() || config.device_config_path.is_some() || config.name.is_some()
}

async fn load_rtcp_identity_material(
    config: &RtcpStackConfig,
) -> StackResult<RtcpIdentityMaterial> {
    if let Some(identity) = config.identity.as_deref() {
        if has_legacy_rtcp_identity_config(config) {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "rtcp identity cannot be mixed with key_path/device_config_path/name"
            ));
        }
        return load_rtcp_identity_from_manager(
            identity,
            config.identity_manager.as_ref(),
            config.device_doc_jwt.as_deref(),
        )
        .await;
    }

    if config.identity_manager.is_some() {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "rtcp identity is required when identity_manager is configured"
        ));
    }

    load_legacy_rtcp_identity_material(config).await
}

async fn load_legacy_rtcp_identity_material(
    config: &RtcpStackConfig,
) -> StackResult<RtcpIdentityMaterial> {
    let key_path = config.key_path.as_deref().ok_or(stack_err!(
        StackErrorCode::InvalidConfig,
        "key_path is required"
    ))?;
    let private_key = load_raw_private_key(Path::new(key_path)).map_err(into_stack_err!(
        StackErrorCode::InvalidConfig,
        "load private key {} failed",
        key_path
    ))?;
    let public_key = encode_ed25519_pkcs8_sk_to_pk(&private_key);
    let (device_config, device_doc_jwt) = if let Some(path) = config.device_config_path.as_ref() {
        let content = tokio::fs::read_to_string(path)
            .await
            .map_err(into_stack_err!(
                StackErrorCode::InvalidConfig,
                "load device config {} failed",
                path
            ))?;
        let (device_config, device_doc_jwt) =
            load_device_config_from_path(content.as_str(), path, &public_key, None)?;
        // 只在逻辑名(必须有 jwt 才能启动)时探测:did:dev 的 hello 不带
        // doc_jwt 时对端零解析成本即可验证,不要平白增加 owner 解析负担。
        if device_doc_jwt.is_none()
            && config.device_doc_jwt.is_none()
            && device_config.id.method != "dev"
        {
            match probe_sibling_device_doc_jwt(Path::new(path), &public_key, &device_config.id) {
                Some((device_config, jwt)) => (device_config, Some(jwt)),
                None => (device_config, None),
            }
        } else {
            (device_config, device_doc_jwt)
        }
    } else if let Some(device_doc_jwt) = config.device_doc_jwt.as_deref() {
        let device_doc_jwt = normalize_device_doc_jwt(device_doc_jwt)?;
        load_device_config_from_path(device_doc_jwt.as_str(), "device_doc_jwt", &public_key, None)?
    } else {
        if config.name.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "name is required"
            ));
        }
        (
            DeviceDocument::new(config.name.as_ref().unwrap().as_str(), public_key.clone()),
            None,
        )
    };

    let material = RtcpIdentityMaterial {
        device_config,
        device_doc_jwt,
        private_key,
        public_key,
    };

    let material = apply_explicit_device_doc_jwt(material, config.device_doc_jwt.as_deref())?;
    require_rtcp_identity_material_hostname_form(material)
}

async fn load_rtcp_identity_from_manager(
    identity: &str,
    identity_manager: Option<&RtcpIdentityManagerConfig>,
    device_doc_jwt: Option<&str>,
) -> StackResult<RtcpIdentityMaterial> {
    let identity = identity.trim();
    if identity.is_empty() {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "rtcp identity is empty"
        ));
    }
    let expected_did = DID::from_str(identity).map_err(into_stack_err!(
        StackErrorCode::InvalidConfig,
        "invalid rtcp identity {}",
        identity
    ))?;
    require_rtcp_hostname_form_did(&expected_did, "rtcp identity")?;
    let roots = build_rtcp_identity_roots(identity_manager)?;
    let private_key_path = roots
        .security_file(
            identity,
            IdentityUsage::Authentication,
            IdentityMaterial::PrivateKey,
        )
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "resolve rtcp identity private key failed"
        ))?;
    let private_key = load_raw_private_key(private_key_path.as_path()).map_err(into_stack_err!(
        StackErrorCode::InvalidConfig,
        "load rtcp identity private key {} failed",
        private_key_path.display()
    ))?;
    let public_key = encode_ed25519_pkcs8_sk_to_pk(&private_key);

    if let Some(device_doc_jwt) = device_doc_jwt {
        let device_doc_jwt = normalize_device_doc_jwt(device_doc_jwt)?;
        let (device_config, device_doc_jwt) = load_device_config_from_path(
            device_doc_jwt.as_str(),
            "device_doc_jwt",
            &public_key,
            Some(&expected_did),
        )?;
        let material = RtcpIdentityMaterial {
            device_config,
            device_doc_jwt,
            private_key,
            public_key,
        };
        require_device_doc_jwt_for_logical_did(
            &material.device_config,
            material.device_doc_jwt.as_ref(),
        )?;
        return require_rtcp_identity_material_hostname_form(material);
    }

    let device_doc_jwt_path = roots
        .public_file(
            identity,
            IdentityUsage::Authentication,
            IdentityMaterial::DidDocJwt(Some(DidDocType::Device)),
        )
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "resolve rtcp identity device doc jwt failed"
        ))?;
    // buckyos 落盘用的是 device_doc.jwt(见 buckyos-api device_identity),
    // 与 name-client 的 device.jwt 约定并存,两个名字都探测。
    let buckyos_device_doc_jwt_path = roots
        .public_dir(identity)
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "resolve rtcp identity public dir failed"
        ))?
        .join(BUCKYOS_DEVICE_DOC_JWT_FILE_NAME);
    let did_json_path = roots
        .public_file(
            identity,
            IdentityUsage::Authentication,
            IdentityMaterial::DidDocJson(None),
        )
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "resolve rtcp identity did.json failed"
        ))?;

    let (document_path, prefer_jwt) = if device_doc_jwt_path.exists() {
        (device_doc_jwt_path, true)
    } else if buckyos_device_doc_jwt_path.exists() {
        (buckyos_device_doc_jwt_path, true)
    } else {
        (did_json_path, false)
    };
    let content = tokio::fs::read_to_string(&document_path)
        .await
        .map_err(into_stack_err!(
            StackErrorCode::InvalidConfig,
            "load rtcp identity document {} failed",
            document_path.display()
        ))?;
    let (device_config, device_doc_jwt) = load_device_config_from_path(
        content.as_str(),
        document_path.to_string_lossy().as_ref(),
        &public_key,
        Some(&expected_did),
    )?;

    if prefer_jwt && device_doc_jwt.is_none() {
        return Err(stack_err!(
            StackErrorCode::InvalidConfig,
            "rtcp identity {} must contain a device document jwt",
            document_path.display()
        ));
    }

    let material = RtcpIdentityMaterial {
        device_config,
        device_doc_jwt,
        private_key,
        public_key,
    };
    require_device_doc_jwt_for_logical_did(
        &material.device_config,
        material.device_doc_jwt.as_ref(),
    )?;
    require_rtcp_identity_material_hostname_form(material)
}

impl RtcpStack {
    pub fn builder() -> RtcpStackBuilder {
        RtcpStackBuilder::new()
    }

    async fn start_keep_tunnels(&self) {
        let keep_tunnels = self.keep_tunnel.lock().unwrap().clone();
        for tunnel in keep_tunnels {
            self.start_keep_tunnel(tunnel).await;
        }
    }

    fn record_liveness_probe(missed_pongs: &mut u32, reachable: bool, max_missed: u32) -> bool {
        if reachable {
            *missed_pongs = 0;
            return false;
        }
        *missed_pongs = missed_pongs.saturating_add(1);
        *missed_pongs >= max_missed
    }

    async fn start_keep_tunnel(&self, tunnel: String) {
        let tunnel_url = format!("rtcp://{}", tunnel);
        info!("Will keep tunnel: {}", tunnel_url);
        let tunnel_url = match Url::parse(tunnel_url.as_str()) {
            Ok(url) => url,
            Err(err) => {
                warn!("Invalid tunnel url: {}", err);
                return;
            }
        };

        let tunnel_manager = self.tunnel_manager.clone();
        let rtcp = match self.rtcp_ref.lock().unwrap().clone() {
            Some(rtcp) => rtcp,
            None => {
                warn!(
                    "RTCP runtime is not available for keep tunnel {}",
                    tunnel_url
                );
                return;
            }
        };
        let liveness = self.liveness.clone();
        tunnel_manager.pin_tunnel_url(&tunnel_url).await;
        let task_tunnel_manager = tunnel_manager.clone();
        let task_tunnel_url = tunnel_url.clone();
        let handle = tokio::task::spawn(async move {
            let mut missed_pongs = 0u32;
            loop {
                let options = TunnelProbeOptions {
                    force_probe: true,
                    timeout_ms: Some(liveness.pong_timeout_secs.saturating_mul(1000)),
                    ..TunnelProbeOptions::default()
                };
                let mut status = match rtcp.probe_url(&task_tunnel_url, &options).await {
                    Ok(status) => status,
                    Err(err) => crate::tunnel_url_status::unreachable_status(
                        &task_tunnel_url,
                        &normalize_tunnel_url(&task_tunnel_url),
                        crate::tunnel_mgr::now_ms(),
                        TunnelUrlStatusSource::KeepAlive,
                        format!("keep-tunnel probe: {}", err),
                    ),
                };
                status.source = TunnelUrlStatusSource::KeepAlive;
                let last_ok = status.state == TunnelUrlState::Reachable;
                task_tunnel_manager.record_status_observation(status).await;

                if Self::record_liveness_probe(
                    &mut missed_pongs,
                    last_ok,
                    liveness.max_missed_pongs,
                ) {
                    warn!(
                        "RTCP keep tunnel {} missed Pong ({}/{})",
                        task_tunnel_url, missed_pongs, liveness.max_missed_pongs
                    );
                    rtcp.close_tunnel_for_url(&task_tunnel_url, "keep-tunnel liveness exhausted")
                        .await;
                    missed_pongs = 0;
                } else if !last_ok {
                    warn!(
                        "RTCP keep tunnel {} missed Pong ({}/{})",
                        task_tunnel_url, missed_pongs, liveness.max_missed_pongs
                    );
                }

                tokio::time::sleep(std::time::Duration::from_secs(liveness.ping_interval_secs))
                    .await;
            }
        });
        self.keep_tunnel_tasks.lock().unwrap().insert(
            tunnel,
            KeepTunnelTask {
                handle,
                tunnel_manager,
                tunnel_url,
            },
        );
    }

    async fn stop_keep_tunnel(&self, tunnel: &str) {
        let task = self.keep_tunnel_tasks.lock().unwrap().remove(tunnel);
        if let Some(task) = task {
            Self::shutdown_keep_tunnel_task(task).await;
        }
    }

    async fn shutdown_keep_tunnel_task(task: KeepTunnelTask) {
        task.handle.abort();
        let _ = task.handle.await;
        task.tunnel_manager.unpin_tunnel_url(&task.tunnel_url).await;
    }

    async fn shutdown_keep_tunnels(&self) {
        let tasks = self
            .keep_tunnel_tasks
            .lock()
            .unwrap()
            .drain()
            .map(|(_, task)| task)
            .collect::<Vec<_>>();
        for task in tasks {
            Self::shutdown_keep_tunnel_task(task).await;
        }
    }

    async fn shutdown_runtime(&self) {
        self.shutdown_keep_tunnels().await;
        if let Some(builder) = self.registered_tunnel_builder.lock().unwrap().take() {
            self.tunnel_manager
                .remove_owned_tunnel_builder("rtcp", &self.id, &builder);
            self.tunnel_manager
                .remove_owned_tunnel_builder("rudp", &self.id, &builder);
        }
        let rtcp = self.rtcp_ref.lock().unwrap().clone();
        if let Some(rtcp) = rtcp {
            rtcp.shutdown().await;
        }
        self.rtcp_ref.lock().unwrap().take();
        self.rtcp.lock().unwrap().take();
    }

    async fn apply_keep_tunnels(&self, keep_tunnels: Vec<String>) {
        let _update_guard = self.keep_tunnel_update_lock.lock().await;
        let old_tunnels = self.keep_tunnel.lock().unwrap().clone();
        for tunnel in old_tunnels
            .iter()
            .filter(|tunnel| !keep_tunnels.contains(tunnel))
        {
            self.stop_keep_tunnel(tunnel).await;
        }

        *self.keep_tunnel.lock().unwrap() = keep_tunnels.clone();
        for tunnel in keep_tunnels {
            if !old_tunnels.contains(&tunnel) {
                self.start_keep_tunnel(tunnel).await;
            }
        }
    }

    async fn create(mut builder: RtcpStackBuilder) -> StackResult<Self> {
        builder.security.validate().map_err(|e| {
            stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid rtcp security config: {}",
                e
            )
        })?;
        if builder.id.is_none() {
            return Err(stack_err!(StackErrorCode::InvalidConfig, "id is required"));
        }
        if builder.bind_addr.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "bind is required"
            ));
        }
        if builder.device_config.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "device_config is required"
            ));
        }
        if builder.private_key.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "private_key is required"
            ));
        }
        if builder.hook_point.is_none() {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "hook_point is required"
            ));
        }

        let id = builder.id.take().unwrap();
        let bind_addr = builder.bind_addr.clone().unwrap();
        let keep_tunnel = validate_keep_tunnels(&builder.keep_tunnel)?;
        let device_config = builder.device_config.take().unwrap();
        let device_id = device_config.id.to_string();
        let private_key = builder.private_key.take().unwrap();
        let device_public_key = encode_ed25519_pkcs8_sk_to_pk(&private_key);
        let device_doc_jwt = builder
            .device_doc_jwt
            .take()
            .map(|jwt| normalize_device_doc_jwt(jwt.as_str()))
            .transpose()?;
        if let Some(device_doc_jwt) = device_doc_jwt.as_ref() {
            load_device_config_from_path(
                device_doc_jwt.as_str(),
                "device_doc_jwt",
                &device_public_key,
                Some(&device_config.id),
            )?;
        }
        require_device_doc_jwt_for_logical_did(&device_config, device_doc_jwt.as_ref())?;
        let connection_manager = builder.connection_manager.clone();
        let stack_context = if let Some(stack_context) = builder.stack_context.take() {
            stack_context
        } else {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "stack_context is required"
            ));
        };
        let handler = RtcpConnectionHandler::create_with_max_datagram(
            builder.hook_point.unwrap(),
            builder.on_new_tunnel_hook_point.take(),
            stack_context.clone(),
            connection_manager.clone(),
            builder.io_dump,
            builder.security.limits.max_datagram_bytes,
            builder.stream_idle_timeout,
            builder.connect_timeout,
        )
        .await?;
        let handler = Arc::new(RwLock::new(Arc::new(handler)));
        let listener = Listener::new(
            bind_addr.clone(),
            connection_manager.clone(),
            handler.clone(),
        );
        let mut rtcp = RTcp::new(
            device_config.id.clone(),
            bind_addr.clone(),
            Some(private_key),
            device_doc_jwt,
            Arc::new(listener),
        );
        rtcp.set_security_config(builder.security.clone())
            .map_err(|e| stack_err!(StackErrorCode::InvalidConfig, "{}", e))?;
        info!(
            "RTCP v4 security for stack {}: peer requirement={:?}, DNS TXT bootstrap={}, \
             inbound anonymous={:?}, named relation={:?}; self-declared fallback is unavailable",
            id,
            builder.security.peer_identity.requirement,
            builder.security.peer_identity.dns_txt_bootstrap,
            builder.security.inbound_admission.anonymous,
            builder.security.inbound_admission.named_min_relation
        );
        if builder.security.peer_identity.dns_txt_bootstrap {
            warn!(
                "RTCP stack {} explicitly enables non-authoritative DNS TXT identity bootstrap",
                id
            );
        }
        rtcp.set_reuse_address(builder.reuse_address);
        Ok(Self {
            id,
            bind_addr,
            device_id,
            device_public_key,
            keep_tunnel: Mutex::new(keep_tunnel),
            liveness: builder.security.liveness.clone(),
            security: builder.security.clone(),
            reuse_address: builder.reuse_address,
            rtcp: Mutex::new(Some(rtcp)),
            rtcp_ref: Mutex::new(None),
            connection_manager,
            tunnel_manager: stack_context.tunnel_manager.clone(),
            handler,
            prepare_handler: Arc::new(Default::default()),
            prepare_keep_tunnel: Mutex::new(None),
            keep_tunnel_update_lock: tokio::sync::Mutex::new(()),
            keep_tunnel_tasks: Mutex::new(HashMap::new()),
            registered_tunnel_builder: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl Stack for RtcpStack {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Rtcp
    }

    fn get_bind_addr(&self) -> String {
        self.bind_addr.clone()
    }

    async fn start(&self) -> StackResult<()> {
        let mut rtcp = { self.rtcp.lock().unwrap().take().unwrap() };
        // Provide the tunnel framework entry point so create_tunnel can build
        // bootstrap streams when the stack id carries a `params@remote` prefix.
        rtcp.set_tunnel_manager(self.tunnel_manager.clone());
        rtcp.start()
            .await
            .map_err(|e| stack_err!(StackErrorCode::IoError, "start rtcp failed: {:?}", e))?;
        let rtcp = Arc::new(rtcp);
        let tunnel_builder = Arc::new(RtcpTunnelBuilder::new(rtcp.clone()));
        self.tunnel_manager
            .register_owned_tunnel_builder("rtcp", &self.id, tunnel_builder.clone());
        self.tunnel_manager
            .register_owned_tunnel_builder("rudp", &self.id, tunnel_builder.clone());
        *self.registered_tunnel_builder.lock().unwrap() = Some(tunnel_builder);
        *self.rtcp_ref.lock().unwrap() = Some(rtcp);
        self.start_keep_tunnels().await;
        Ok(())
    }

    async fn shutdown(&self) {
        self.shutdown_runtime().await;
    }

    async fn prepare_update(
        &self,
        config: Arc<dyn StackConfig>,
        context: Option<Arc<dyn StackContext>>,
    ) -> StackResult<()> {
        let config = config
            .as_ref()
            .as_any()
            .downcast_ref::<RtcpStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid rtcp stack config"
            ))?;

        if config.id != self.id {
            return Err(stack_err!(StackErrorCode::InvalidConfig, "id unmatch"));
        }

        if config.bind != self.bind_addr {
            return Err(stack_err!(StackErrorCode::BindUnmatched, "bind unmatch"));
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
        let updated_security = RtcpSecurityConfig {
            peer_identity: config.peer_identity.clone(),
            inbound_admission: config.inbound_admission.clone(),
            liveness: config.liveness.clone(),
            limits: config.limits.clone(),
        };
        updated_security.validate().map_err(|e| {
            stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid rtcp security config: {}",
                e
            )
        })?;
        if updated_security != self.security {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "rtcp security policy change requires stack restart"
            ));
        }

        let identity_material = load_rtcp_identity_material(config).await?;
        if identity_material.device_config.id.to_string() != self.device_id {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "rtcp identity change requires stack restart"
            ));
        }
        if identity_material.public_key != self.device_public_key {
            return Err(stack_err!(
                StackErrorCode::InvalidConfig,
                "rtcp private key change requires stack restart"
            ));
        }

        let env = match context {
            Some(context) => {
                let rtcp_context = context
                    .as_ref()
                    .as_any()
                    .downcast_ref::<RtcpStackContext>()
                    .ok_or(stack_err!(
                        StackErrorCode::InvalidConfig,
                        "invalid rtcp stack context"
                    ))?;
                Arc::new(rtcp_context.clone())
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
        let keep_tunnels = validate_keep_tunnels(&config.keep_tunnel)?;
        let handler = RtcpConnectionHandler::create_with_max_datagram(
            config.hook_point.clone(),
            config.on_new_tunnel_hook_point.clone(),
            env,
            self.connection_manager.clone(),
            io_dump,
            config.limits.max_datagram_bytes,
            stream_idle_timeout_from_secs(config.stream_idle_timeout),
            connect_timeout_from_secs(config.connect_timeout),
        )
        .await?;
        *self.prepare_handler.write().unwrap() = Some(Arc::new(handler));
        *self.prepare_keep_tunnel.lock().unwrap() = Some(keep_tunnels);
        Ok(())
    }

    async fn commit_update(&self) {
        if let Some(handler) = self.prepare_handler.write().unwrap().take() {
            *self.handler.write().unwrap() = handler;
        }
        let keep_tunnels = { self.prepare_keep_tunnel.lock().unwrap().take() };
        if let Some(keep_tunnels) = keep_tunnels {
            self.apply_keep_tunnels(keep_tunnels).await;
        }
    }

    async fn rollback_update(&self) {
        self.prepare_handler.write().unwrap().take();
        self.prepare_keep_tunnel.lock().unwrap().take();
    }
}

pub struct RtcpStackBuilder {
    id: Option<String>,
    bind_addr: Option<String>,
    keep_tunnel: Vec<String>,
    device_config: Option<DeviceDocument>,
    device_doc_jwt: Option<String>,
    private_key: Option<[u8; 48]>,
    hook_point: Option<ProcessChainConfigs>,
    on_new_tunnel_hook_point: Option<ProcessChainConfigs>,
    connection_manager: Option<ConnectionManagerRef>,
    stack_context: Option<Arc<RtcpStackContext>>,
    io_dump: Option<IoDumpStackConfig>,
    reuse_address: bool,
    security: RtcpSecurityConfig,
    stream_idle_timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
}

impl RtcpStackBuilder {
    fn new() -> Self {
        Self {
            id: None,
            bind_addr: None,
            keep_tunnel: vec![],
            device_config: None,
            device_doc_jwt: None,
            private_key: None,
            hook_point: None,
            on_new_tunnel_hook_point: None,
            connection_manager: None,
            stack_context: None,
            io_dump: None,
            reuse_address: super::DEFAULT_TCP_REUSE_ADDRESS,
            security: RtcpSecurityConfig::default(),
            stream_idle_timeout: stream_idle_timeout_from_secs(None),
            connect_timeout: connect_timeout_from_secs(None),
        }
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn bind(mut self, bind_addr: String) -> Self {
        self.bind_addr = Some(bind_addr);
        self
    }

    pub fn keep_tunnel(mut self, keep_tunnel: Vec<String>) -> Self {
        self.keep_tunnel = keep_tunnel;
        self
    }

    pub fn device_config(mut self, device_config: DeviceDocument) -> Self {
        self.device_config = Some(device_config);
        self
    }

    pub fn device_doc_jwt(mut self, device_doc_jwt: String) -> Self {
        self.device_doc_jwt = Some(device_doc_jwt);
        self
    }

    pub fn private_key(mut self, private_key: [u8; 48]) -> Self {
        self.private_key = Some(private_key);
        self
    }

    pub fn hook_point(mut self, hook_point: ProcessChainConfigs) -> Self {
        self.hook_point = Some(hook_point);
        self
    }

    pub fn on_new_tunnel_hook_point(
        mut self,
        on_new_tunnel_hook_point: ProcessChainConfigs,
    ) -> Self {
        self.on_new_tunnel_hook_point = Some(on_new_tunnel_hook_point);
        self
    }

    pub fn connection_manager(mut self, connection_manager: ConnectionManagerRef) -> Self {
        self.connection_manager = Some(connection_manager);
        self
    }

    pub fn stack_context(mut self, stack_context: Arc<RtcpStackContext>) -> Self {
        self.stack_context = Some(stack_context);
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

    pub fn stream_idle_timeout(mut self, stream_idle_timeout: std::time::Duration) -> Self {
        self.stream_idle_timeout = stream_idle_timeout;
        self
    }

    pub fn connect_timeout(mut self, connect_timeout: std::time::Duration) -> Self {
        self.connect_timeout = connect_timeout;
        self
    }

    pub fn security(mut self, security: RtcpSecurityConfig) -> Self {
        self.security = security;
        self
    }

    pub async fn build(self) -> StackResult<RtcpStack> {
        RtcpStack::create(self).await
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RtcpIdentityManagerConfig {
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

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct RtcpStackConfig {
    pub id: String,
    pub protocol: StackProtocol,
    pub bind: String,
    pub hook_point: Vec<crate::ProcessChainConfig>,
    #[serde(default, alias = "keep-tunnel", skip_serializing_if = "Vec::is_empty")]
    pub keep_tunnel: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_new_tunnel_hook_point: Option<Vec<crate::ProcessChainConfig>>,
    #[serde(
        default,
        alias = "did",
        alias = "device_did",
        skip_serializing_if = "Option::is_none"
    )]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_manager: Option<RtcpIdentityManagerConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_config_path: Option<String>,
    #[serde(
        default,
        alias = "device-doc-jwt",
        alias = "device_document_jwt",
        skip_serializing_if = "Option::is_none"
    )]
    pub device_doc_jwt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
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
    #[serde(default)]
    pub peer_identity: RtcpPeerIdentityConfig,
    #[serde(default)]
    pub inbound_admission: RtcpInboundAdmissionConfig,
    #[serde(default)]
    pub liveness: RtcpLivenessConfig,
    #[serde(default)]
    pub limits: RtcpLimitsConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_idle_timeout: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_timeout: Option<u64>,
}

impl crate::StackConfig for RtcpStackConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn stack_protocol(&self) -> StackProtocol {
        StackProtocol::Rtcp
    }

    fn get_config_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

pub struct RtcpStackFactory {
    connection_manager: ConnectionManagerRef,
}

impl RtcpStackFactory {
    pub fn new(connection_manager: ConnectionManagerRef) -> Self {
        Self { connection_manager }
    }
}

#[async_trait::async_trait]
impl StackFactory for RtcpStackFactory {
    async fn create(
        &self,
        config: Arc<dyn StackConfig>,
        context: Arc<dyn StackContext>,
    ) -> StackResult<StackRef> {
        let config = config
            .as_any()
            .downcast_ref::<RtcpStackConfig>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid rtcp stack config"
            ))?;

        let identity_material = load_rtcp_identity_material(config).await?;
        let stack_context = context
            .as_ref()
            .as_any()
            .downcast_ref::<RtcpStackContext>()
            .ok_or(stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid rtcp stack context"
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
        let stack = RtcpStack::builder()
            .id(config.id.clone())
            .bind(config.bind.clone())
            .keep_tunnel(config.keep_tunnel.clone())
            .connection_manager(self.connection_manager.clone())
            .device_config(identity_material.device_config)
            .private_key(identity_material.private_key)
            .hook_point(config.hook_point.clone())
            .security(RtcpSecurityConfig {
                peer_identity: config.peer_identity.clone(),
                inbound_admission: config.inbound_admission.clone(),
                liveness: config.liveness.clone(),
                limits: config.limits.clone(),
            });
        let stack = if let Some(on_new_tunnel_hook_point) = config.on_new_tunnel_hook_point.clone()
        {
            stack.on_new_tunnel_hook_point(on_new_tunnel_hook_point)
        } else {
            stack
        };
        let stack = if let Some(device_doc_jwt) = identity_material.device_doc_jwt {
            stack.device_doc_jwt(device_doc_jwt)
        } else {
            stack
        };
        let stack = stack
            .stack_context(stack_context.clone())
            .io_dump(io_dump)
            .reuse_address(
                config
                    .reuse_address
                    .unwrap_or(super::DEFAULT_TCP_REUSE_ADDRESS),
            )
            .stream_idle_timeout(stream_idle_timeout_from_secs(config.stream_idle_timeout))
            .connect_timeout(connect_timeout_from_secs(config.connect_timeout))
            .build()
            .await?;
        Ok(Arc::new(stack))
    }
}

fn sanitize_keep_tunnels(keep_tunnels: &[String]) -> Vec<String> {
    let mut result = Vec::new();
    let mut dedup = HashSet::new();
    for keep_tunnel in keep_tunnels {
        let keep_tunnel = keep_tunnel.trim();
        if keep_tunnel.is_empty() {
            continue;
        }
        if dedup.insert(keep_tunnel.to_string()) {
            result.push(keep_tunnel.to_string());
        }
    }
    result
}

fn validate_keep_tunnels(keep_tunnels: &[String]) -> StackResult<Vec<String>> {
    let keep_tunnels = sanitize_keep_tunnels(keep_tunnels);
    for tunnel in &keep_tunnels {
        Url::parse(&format!("rtcp://{}", tunnel)).map_err(|error| {
            stack_err!(
                StackErrorCode::InvalidConfig,
                "invalid keep_tunnel '{}': {}",
                tunnel,
                error
            )
        })?;
    }
    Ok(keep_tunnels)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "rtcp_stack_tests.rs"]
mod tests;
