use std::collections::HashMap;
use std::f32::consts::E;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use async_trait::async_trait;
use buckyos_kit::AsyncStream;

use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use hickory_server::authority::{
    Catalog, MessageRequest, MessageResponse, MessageResponseBuilder, Queries,
};
use hickory_server::proto::op::*;
use hickory_server::proto::rr::*;
use hickory_server::server::{Request, RequestHandler, RequestInfo, ResponseHandler, ResponseInfo};
use hickory_server::ServerFuture;
use log::trace;
use log::{debug, error, info, warn};
use rdata::{A, AAAA, CNAME, NS, PTR, SOA, TXT};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::cmd_resolve::{CmdResolve, RESOLVE_NO_DATA};
use crate::dns_forward::{forward_query, forward_query_group};
use crate::map_collection_to_nameinfo;
use anyhow::Result;
use cyfs_gateway_lib::*;
use cyfs_process_chain::{
    CollectionValue, CommandControl, MemoryMapCollection, ProcessChainLibExecutor,
};
use futures::stream::{self, StreamExt};
use hickory_proto::op::message::EmitAndCount;
use hickory_proto::serialize::txt::RDataParser;
use hickory_proto::xfer::{Protocol, SerialMessage};
use hickory_proto::{ProtoError, ProtoErrorKind};
use name_client::{DnsProvider, LocalConfigDnsProvider, NameInfo, NsProvider, RecordType};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::time::timeout;
use url::Url;

const DNS_TCP_MAX_MESSAGE_SIZE: usize = u16::MAX as usize;
const DNS_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

//TODO: dns_provider is realy a demo implementation, must refactor before  used in a offical server.
fn nameinfo_to_rdata(record_type: &str, name_info: &NameInfo) -> Result<Vec<RData>> {
    match record_type {
        "A" => {
            let mut records = Vec::new();
            // Convert all IPv4 addresses to A records
            for addr in name_info.address.iter() {
                match addr {
                    IpAddr::V4(addr) => {
                        records.push(RData::A(A::from(*addr)));
                    }
                    _ => {
                        debug!("Skipping non-IPv4 address");
                        continue;
                    }
                }
            }

            Ok(records)
        }
        "AAAA" => {
            let mut records = Vec::new();
            // Convert all IPv6 addresses to AAAA records
            for addr in name_info.address.iter() {
                match addr {
                    IpAddr::V6(addr) => {
                        records.push(RData::AAAA(AAAA::from(*addr)));
                    }
                    _ => {
                        debug!("Skipping non-IPv6 address");
                        continue;
                    }
                }
            }

            Ok(records)
        }
        "CNAME" => {
            if name_info.cname.is_none() {
                return Err(anyhow::anyhow!("CNAME is none"));
            }
            let cname = name_info.cname.clone().unwrap();
            let mut records = Vec::new();
            records.push(RData::CNAME(CNAME(Name::from_str(cname.as_str()).unwrap())));
            return Ok(records);
        }
        "HTTPS" => {
            // Recognize HTTPS/SVCB queries, but treat them as NODATA until
            // explicit HTTPS record support is added.
            return Ok(vec![]);
        }
        "TXT" => {
            let mut records = Vec::new();
            for txt in name_info.txt.iter() {
                records.push(RData::TXT(TXT::new(vec![txt.clone()])));
            }
            return Ok(records);
        }
        "CAA" => {
            let mut records = Vec::new();
            for caa in name_info.caa.iter() {
                let rdata =
                    RData::try_from_str(hickory_server::proto::rr::RecordType::CAA, caa.as_str())
                        .map_err(|e| anyhow::anyhow!("invalid CAA {}: {}", caa, e))?;
                records.push(rdata);
            }
            return Ok(records);
        }
        "PTR" => {
            if name_info.ptr_records.is_empty() {
                return Err(anyhow::anyhow!("PTR is none"));
            }
            let mut records = Vec::new();
            for ptr in name_info.ptr_records.iter() {
                let target = Name::from_str(ptr)
                    .or_else(|_| Name::from_str(format!("{}.", ptr).as_str()))
                    .map_err(|e| anyhow::anyhow!("invalid PTR target {}: {}", ptr, e))?;
                records.push(RData::PTR(PTR(target)));
            }
            return Ok(records);
        }
        _ => {
            return Err(anyhow::anyhow!("Unknown record type:{}", record_type));
        }
    }
}

/// The response codes a process chain can answer with. `noerror` is the answer
/// "the name exists, but not with this record type".
fn parse_rcode(name: &str) -> ServerResult<ResponseCode> {
    match name.to_ascii_lowercase().as_str() {
        "noerror" => Ok(ResponseCode::NoError),
        "formerr" => Ok(ResponseCode::FormErr),
        "servfail" => Ok(ResponseCode::ServFail),
        "nxdomain" => Ok(ResponseCode::NXDomain),
        "notimp" => Ok(ResponseCode::NotImp),
        "refused" => Ok(ResponseCode::Refused),
        _ => Err(server_err!(
            ServerErrorCode::InvalidParam,
            "unknown dns rcode {}",
            name
        )),
    }
}

fn normalize_fqdn(name: &Name) -> String {
    name.to_utf8().trim_end_matches('.').to_ascii_lowercase()
}

fn authority_name(value: &str) -> ServerResult<Name> {
    Name::from_str(format!("{}.", value.trim_end_matches('.')).as_str()).map_err(|error| {
        server_err!(
            ServerErrorCode::EncodeError,
            "invalid authoritative DNS name {}: {}",
            value,
            error
        )
    })
}

fn zone_ns_record(authority: &DnsAuthority) -> ServerResult<Record> {
    Ok(Record::from_rdata(
        authority_name(authority.zone_apex.as_str())?,
        authority.positive_ttl,
        RData::NS(NS(authority_name(authority.primary_ns.as_str())?)),
    ))
}

fn zone_soa_record(authority: &DnsAuthority, negative: bool) -> ServerResult<Record> {
    let ttl = if negative {
        authority.positive_ttl.min(authority.soa_minimum)
    } else {
        authority.positive_ttl
    };
    Ok(Record::from_rdata(
        authority_name(authority.zone_apex.as_str())?,
        ttl,
        RData::SOA(SOA::new(
            authority_name(authority.primary_ns.as_str())?,
            authority_name(authority.responsible_mailbox.as_str())?,
            authority.soa_serial,
            authority.soa_refresh,
            authority.soa_retry,
            authority.soa_expire,
            authority.soa_minimum,
        )),
    ))
}

/// Trait for handling incoming requests, and providing a message response.
#[async_trait::async_trait]
trait DnsRequestHandler<'q, 'a, Answers, NameServers, Soa, Additionals>:
    Send + Sync + Unpin + 'static
where
    Answers: Iterator<Item = &'a Record> + Send + 'a,
    NameServers: Iterator<Item = &'a Record> + Send + 'a,
    Soa: Iterator<Item = &'a Record> + Send + 'a,
    Additionals: Iterator<Item = &'a Record> + Send + 'a,
{
    async fn handle_request(
        &self,
        request: &Request,
    ) -> MessageResponse<
        '_,
        'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
        impl Iterator<Item = &'a Record> + Send + 'a,
    >;
}

pub(crate) struct CyfsQueriesEmitAndCount {
    /// Number of queries in this segment
    length: usize,
    /// Use the first query, if it exists, to pre-populate the string compression cache
    first_query: Option<LowerQuery>,
    /// The cached rendering of the original (wire-format) queries
    cached_serialized: Vec<u8>,
}

impl CyfsQueriesEmitAndCount {
    fn new() -> Self {
        CyfsQueriesEmitAndCount {
            length: 0,
            first_query: None,
            cached_serialized: vec![],
        }
    }
}

impl EmitAndCount for CyfsQueriesEmitAndCount {
    fn emit(&mut self, encoder: &mut BinEncoder<'_>) -> std::result::Result<usize, ProtoError> {
        let original_offset = encoder.offset();
        encoder.emit_vec(self.cached_serialized.as_slice())?;
        if !encoder.is_canonical_names() && self.first_query.is_some() {
            encoder.store_label_pointer(
                original_offset,
                original_offset + self.cached_serialized.len(),
            )
        }
        Ok(self.length)
    }
}

pub struct InnerDnsRecordManager {
    records: RwLock<HashMap<String, HashMap<String, NameInfo>>>,
}
pub type InnerDnsRecordManagerRef = Arc<InnerDnsRecordManager>;

impl InnerDnsRecordManager {
    pub fn new() -> Arc<Self> {
        Arc::new(InnerDnsRecordManager {
            records: RwLock::new(HashMap::new()),
        })
    }

    pub fn add_record(
        &self,
        name: impl Into<String>,
        record_type: impl Into<String>,
        value: impl Into<String>,
    ) -> ServerResult<()> {
        let name = name.into();
        let record_type = record_type.into();
        let value = value.into();
        let mut records = self.records.write().unwrap();
        match record_type.as_str() {
            "A" | "AAAA" => {
                let ip = IpAddr::from_str(value.as_str()).map_err(into_server_err!(
                    ServerErrorCode::InvalidParam,
                    "invalid ip {}",
                    value
                ))?;
                let info = records
                    .entry(name.clone())
                    .or_insert(HashMap::new())
                    .entry(record_type)
                    .or_insert(NameInfo::new(name.as_str()));
                info.address.push(ip);
            }
            "TXT" => {
                let info = records
                    .entry(name.clone())
                    .or_insert(HashMap::new())
                    .entry(record_type)
                    .or_insert(NameInfo::new(name.as_str()));
                info.txt.push(value);
            }
            "CAA" => {
                let info = records
                    .entry(name.clone())
                    .or_insert(HashMap::new())
                    .entry(record_type)
                    .or_insert(NameInfo::new(name.as_str()));
                info.caa.push(value);
            }
            "CNAME" => {
                let info = records
                    .entry(name.clone())
                    .or_insert(HashMap::new())
                    .entry(record_type)
                    .or_insert(NameInfo::new(name.as_str()));
                info.cname = Some(value);
            }
            _ => {
                return Err(ServerError::new(
                    ServerErrorCode::InvalidParam,
                    format!("Invalid record type:{}", record_type),
                ));
            }
        }
        Ok(())
    }

    pub fn remove_record(&self, name: impl Into<String>, record_type: impl Into<String>) {
        let name = name.into();
        let record_type = record_type.into();
        let mut records = self.records.write().unwrap();
        if let Some(record) = records.get_mut(name.as_str()) {
            record.remove(record_type.as_str());
            if record.is_empty() {
                records.remove(name.as_str());
            }
        }
    }

    /// Removes one value, keeping the other records of the same name: `example.com`
    /// and `*.example.com` share the `_acme-challenge` TXT name.
    pub fn remove_record_value(
        &self,
        name: impl Into<String>,
        record_type: impl Into<String>,
        value: &str,
    ) {
        let name = name.into();
        let record_type = record_type.into();
        let mut records = self.records.write().unwrap();
        let Some(record) = records.get_mut(name.as_str()) else {
            return;
        };
        let Some(info) = record.get_mut(record_type.as_str()) else {
            return;
        };
        match record_type.as_str() {
            "A" | "AAAA" => {
                if let Ok(ip) = IpAddr::from_str(value) {
                    info.address.retain(|address| *address != ip);
                }
            }
            "TXT" => info.txt.retain(|txt| txt != value),
            "CAA" => info.caa.retain(|caa| caa != value),
            "CNAME" => {
                if info.cname.as_deref() == Some(value) {
                    info.cname = None;
                }
            }
            _ => {}
        }
        let empty = info.address.is_empty()
            && info.cname.is_none()
            && info.txt.is_empty()
            && info.caa.is_empty()
            && info.ptr_records.is_empty();
        if empty {
            record.remove(record_type.as_str());
        }
        if record.is_empty() {
            records.remove(name.as_str());
        }
    }

    pub fn get_record(
        &self,
        name: impl Into<String>,
        record_type: impl Into<String>,
    ) -> Option<NameInfo> {
        let name = name.into();
        let record_type = record_type.into();
        let records = self.records.read().unwrap();
        records
            .get(name.as_str())
            .and_then(|record| record.get(record_type.as_str()).cloned())
    }
}

pub struct ProcessChainDnsServer {
    id: String,
    server_mgr: ServerManagerWeakRef,
    tunnel_manager: TunnelManager,
    global_process_chains: Option<GlobalProcessChainsRef>,
    global_collection_manager: Option<GlobalCollectionManagerRef>,
    executor: Arc<Mutex<ProcessChainLibExecutor>>,
    inner_record_manager: InnerDnsRecordManagerRef,
}

impl ProcessChainDnsServer {
    fn response_max_size(request: &Request) -> u16 {
        if request.protocol() == Protocol::Udp {
            request.max_payload()
        } else {
            u16::MAX
        }
    }

    async fn authority_from_collection_value(
        value: &CollectionValue,
    ) -> ServerResult<DnsAuthority> {
        let CollectionValue::Map(map) = value else {
            return Err(server_err!(
                ServerErrorCode::ProcessChainError,
                "RESOLVE_DNS_AUTHORITY is not a map"
            ));
        };

        async fn string_field(
            map: &cyfs_process_chain::MapCollectionRef,
            key: &str,
        ) -> ServerResult<String> {
            map.get(key)
                .await
                .map_err(|error| {
                    server_err!(
                        ServerErrorCode::ProcessChainError,
                        "read authority field {} failed: {}",
                        key,
                        error
                    )
                })?
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::ProcessChainError,
                        "authority field {} is missing or not a string",
                        key
                    )
                })
        }

        async fn number_field<T>(
            map: &cyfs_process_chain::MapCollectionRef,
            key: &str,
        ) -> ServerResult<T>
        where
            T: FromStr,
            T::Err: std::fmt::Display,
        {
            let value = string_field(map, key).await?;
            value.parse::<T>().map_err(|error| {
                server_err!(
                    ServerErrorCode::ProcessChainError,
                    "authority field {} is invalid: {}",
                    key,
                    error
                )
            })
        }

        Ok(DnsAuthority {
            zone_apex: string_field(map, "zone_apex").await?,
            primary_ns: string_field(map, "primary_ns").await?,
            responsible_mailbox: string_field(map, "responsible_mailbox").await?,
            soa_serial: number_field(map, "soa_serial").await?,
            soa_refresh: number_field(map, "soa_refresh").await?,
            soa_retry: number_field(map, "soa_retry").await?,
            soa_expire: number_field(map, "soa_expire").await?,
            soa_minimum: number_field(map, "soa_minimum").await?,
            positive_ttl: number_field(map, "positive_ttl").await?,
        })
    }

    /// Whether the chain ended with a `resolve` that found the name, but no record
    /// of the asked type.
    async fn is_no_data(value: &CollectionValue) -> bool {
        let CollectionValue::Map(map) = value else {
            return false;
        };
        let code = map.get("code").await.ok().flatten();
        code.as_ref().and_then(|code| code.as_str()) == Some(RESOLVE_NO_DATA)
    }

    async fn command_error_to_server_error(&self, value: &CollectionValue) -> Option<ServerError> {
        let CollectionValue::Map(map) = value else {
            return None;
        };

        let code = map.get("code").await.ok().flatten()?;
        let message = map
            .get("message")
            .await
            .ok()
            .flatten()
            .and_then(|value| value.as_str().map(|s| s.to_string()))
            .unwrap_or_default();

        let CollectionValue::String(code) = code else {
            return None;
        };

        let server_code = match code.as_str() {
            "NotFound" => ServerErrorCode::NotFound,
            "DnsQueryError" => ServerErrorCode::DnsQueryError,
            "Rejected" => ServerErrorCode::Rejected,
            "InvalidParam" => ServerErrorCode::InvalidParam,
            _ => ServerErrorCode::ProcessChainError,
        };

        Some(ServerError::new(server_code, message))
    }

    pub async fn create_server(
        id: String,
        server_mgr: ServerManagerWeakRef,
        tunnel_manager: TunnelManager,
        global_process_chains: Option<GlobalProcessChainsRef>,
        global_collection_manager: Option<GlobalCollectionManagerRef>,
        hook_point: ProcessChainConfigs,
        inner_record_manager: InnerDnsRecordManagerRef,
        js_externals: Option<JsExternalsManagerRef>,
    ) -> ServerResult<Self> {
        let resolve_cmd = CmdResolve::new(server_mgr.clone());
        let mut commands = get_external_commands(server_mgr.clone());
        commands.push((
            resolve_cmd.name().to_string(),
            Arc::new(Box::new(resolve_cmd)),
        ));
        let (executor, _) = create_process_chain_executor(
            &hook_point,
            global_process_chains.clone(),
            global_collection_manager.clone(),
            Some(commands),
            js_externals,
        )
        .await
        .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;

        Ok(Self {
            id,
            server_mgr,
            tunnel_manager,
            global_process_chains,
            global_collection_manager,
            executor: Arc::new(Mutex::new(executor)),
            inner_record_manager,
        })
    }

    async fn name_info_to_buffer(
        &self,
        request: &Request,
        request_info: &RequestInfo<'_>,
        record_type: &str,
        name_info: NameInfo,
        authority: Option<&DnsAuthority>,
    ) -> ServerResult<Vec<u8>> {
        let rdata_vec = nameinfo_to_rdata(record_type, &name_info)
            .map_err(|e| server_err!(ServerErrorCode::EncodeError, "{}", e))?;
        let ttl = name_info.ttl.unwrap_or(600);
        let records = rdata_vec
            .into_iter()
            .map(|rdata| Record::from_rdata(request_info.query.name().into(), ttl, rdata))
            .collect::<Vec<_>>();
        if let Some(authority) = authority {
            if records.is_empty() {
                return self.authoritative_negative_response_to_buffer(
                    request,
                    ResponseCode::NoError,
                    authority,
                );
            }
            return self.records_response_to_buffer(
                request,
                ResponseCode::NoError,
                true,
                records,
                vec![],
                vec![],
            );
        }
        self.records_response_to_buffer(
            request,
            ResponseCode::NoError,
            false,
            records,
            vec![],
            vec![],
        )
    }

    fn records_response_to_buffer(
        &self,
        request: &Request,
        response_code: ResponseCode,
        authoritative: bool,
        answers: Vec<Record>,
        name_servers: Vec<Record>,
        soa: Vec<Record>,
    ) -> ServerResult<Vec<u8>> {
        let builder = MessageResponseBuilder::from_message_request(request);
        let mut header = Header::response_from_request(request.header());
        header.set_response_code(response_code);
        header.set_authoritative(authoritative);
        let mut message =
            builder.build(header, answers.iter(), name_servers.iter(), soa.iter(), &[]);

        let mut buffer = Vec::with_capacity(512);
        {
            let mut encoder = BinEncoder::new(&mut buffer);

            encoder.set_max_size(Self::response_max_size(request));

            message
                .destructive_emit(&mut encoder)
                .map_err(into_server_err!(ServerErrorCode::EncodeError))?;
        }

        Ok(buffer)
    }

    fn response_code_to_buffer(
        &self,
        request: &Request,
        response_code: ResponseCode,
    ) -> ServerResult<Vec<u8>> {
        self.records_response_to_buffer(request, response_code, false, vec![], vec![], vec![])
    }

    fn authoritative_zone_response_to_buffer(
        &self,
        request: &Request,
        response_code: ResponseCode,
        answers: Vec<Record>,
        authority_soa: Vec<Record>,
    ) -> ServerResult<Vec<u8>> {
        self.records_response_to_buffer(
            request,
            response_code,
            true,
            answers,
            vec![],
            authority_soa,
        )
    }

    fn authoritative_negative_response_to_buffer(
        &self,
        request: &Request,
        response_code: ResponseCode,
        authority: &DnsAuthority,
    ) -> ServerResult<Vec<u8>> {
        self.authoritative_zone_response_to_buffer(
            request,
            response_code,
            vec![],
            vec![zone_soa_record(authority, true)?],
        )
    }

    fn authoritative_special_response(
        &self,
        request: &Request,
        request_info: &RequestInfo<'_>,
        authority: &DnsAuthority,
    ) -> Option<ServerResult<Vec<u8>>> {
        let query_name = request_info.query.name();
        let query_type = request_info.query.query_type();
        let query_name_str = normalize_fqdn(query_name);
        let is_zone_apex = query_name_str == authority.zone_apex;

        match query_type {
            hickory_server::proto::rr::RecordType::NS if is_zone_apex => {
                Some(zone_ns_record(authority).and_then(|record| {
                    self.authoritative_zone_response_to_buffer(
                        request,
                        ResponseCode::NoError,
                        vec![record],
                        vec![],
                    )
                }))
            }
            hickory_server::proto::rr::RecordType::SOA if is_zone_apex => {
                Some(zone_soa_record(authority, false).and_then(|record| {
                    self.authoritative_zone_response_to_buffer(
                        request,
                        ResponseCode::NoError,
                        vec![record],
                        vec![],
                    )
                }))
            }
            hickory_server::proto::rr::RecordType::NS
            | hickory_server::proto::rr::RecordType::SOA => {
                Some(self.authoritative_negative_response_to_buffer(
                    request,
                    ResponseCode::NoError,
                    authority,
                ))
            }
            _ => None,
        }
    }

    /// An answer that is larger than the client accepts over UDP becomes an
    /// empty one with the TC bit, which makes the client ask again over TCP.
    fn fit_forwarded_answer(&self, request: &Request, answer: Vec<u8>) -> ServerResult<Vec<u8>> {
        if answer.len() <= Self::response_max_size(request) as usize {
            return Ok(answer);
        }
        let mut header = Header::response_from_request(request.header());
        header.set_truncated(true);
        let mut buffer = Vec::with_capacity(512);
        MessageResponseBuilder::from_message_request(request)
            .build_no_records(header)
            .destructive_emit(&mut BinEncoder::new(&mut buffer))
            .map_err(into_server_err!(ServerErrorCode::EncodeError))?;
        Ok(buffer)
    }

    /// Runs the action of `return "<action> ..."`. None if it is not a DNS action.
    async fn run_chain_action(
        &self,
        request: &Request,
        query: &[u8],
        action: &[String],
    ) -> Option<ServerResult<Vec<u8>>> {
        let (cmd, arg) = match action {
            [cmd, arg] => (cmd.as_str(), arg.as_str()),
            _ => return None,
        };
        let answer = match cmd {
            FORWARD_CMD => {
                forward_query(&self.tunnel_manager, query, request.protocol(), arg).await
            }
            FORWARD_GROUP_CMD => match ForwardPlan::decode(arg) {
                Ok(plan) => {
                    forward_query_group(&self.tunnel_manager, query, request.protocol(), plan).await
                }
                Err(e) => Err(server_err!(
                    ServerErrorCode::InvalidConfig,
                    "invalid forward plan: {}",
                    e
                )),
            },
            "rcode" => {
                return Some(
                    parse_rcode(arg).and_then(|code| self.response_code_to_buffer(request, code)),
                )
            }
            _ => return None,
        };
        Some(answer.and_then(|answer| self.fit_forwarded_answer(request, answer)))
    }

    async fn handle_request<'a>(
        &self,
        request: &Request,
        query: &[u8],
        dst_addr: Option<String>,
    ) -> ServerResult<Vec<u8>> {
        if request.op_code() != OpCode::Query {
            return Err(server_err!(
                ServerErrorCode::InvalidDnsOpType,
                "{}",
                request.op_code()
            ));
        }

        // make sure the message type is a query
        if request.message_type() != MessageType::Query {
            return Err(server_err!(
                ServerErrorCode::InvalidDnsMessageType,
                "{}",
                request.message_type()
            ));
        }

        let from_ip = request.src();

        let reqeust_info = request
            .request_info()
            .map_err(into_server_err!(ServerErrorCode::BadRequest))?;
        let name = reqeust_info.query.name().to_string();
        let record_type_str = reqeust_info.query.query_type().to_string();

        // First, check if the record exists in the inner record manager
        if let Some(name_info) = self
            .inner_record_manager
            .get_record(&name, &record_type_str)
        {
            debug!(
                "dns query resolved by provider=inner_record_manager: name={} type={}",
                name, record_type_str
            );
            return self
                .name_info_to_buffer(
                    request,
                    &reqeust_info,
                    record_type_str.as_str(),
                    name_info,
                    None,
                )
                .await;
        }

        let map = MemoryMapCollection::new_ref();
        map.insert("name", CollectionValue::String(name.clone()))
            .await
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "record_type",
            CollectionValue::String(record_type_str.clone()),
        )
        .await
        .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
        map.insert("source_addr", CollectionValue::String(from_ip.to_string()))
            .await
            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_ip",
            CollectionValue::String(from_ip.ip().to_string()),
        )
        .await
        .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
        map.insert(
            "source_port",
            CollectionValue::String(from_ip.port().to_string()),
        )
        .await
        .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
        if let Some(dst_addr) = dst_addr {
            if let Ok(socket_addr) = dst_addr.parse::<SocketAddr>() {
                map.insert(
                    "dest_addr",
                    CollectionValue::String(socket_addr.to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
                map.insert(
                    "dest_ip",
                    CollectionValue::String(socket_addr.ip().to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
                map.insert(
                    "dest_port",
                    CollectionValue::String(socket_addr.port().to_string()),
                )
                .await
                .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
            }
        }

        let executor = { self.executor.lock().unwrap().fork() };
        let chain_env = executor.chain_env().clone();
        let ret = execute_chain(executor, map)
            .await
            .map_err(into_server_err!(ServerErrorCode::ProcessChainError))?;
        if ret.is_error() {
            if Self::is_no_data(ret.value_ref()).await {
                return self.response_code_to_buffer(request, ResponseCode::NoError);
            }
            if let Some(err) = self.command_error_to_server_error(ret.value_ref()).await {
                return Err(err);
            }
            return Err(server_err!(
                ServerErrorCode::ProcessChainError,
                "{}",
                ret.value()
            ));
        }

        // An action the chain chose itself. It comes before the status of an
        // earlier `resolve`, so that a chain can fall back from one to the other.
        if let Some(CommandControl::Return(ret)) = ret.as_control() {
            if let Some(action) = ret.value.as_str().and_then(shlex::split) {
                if let Some(response) = self.run_chain_action(request, query, &action).await {
                    return response;
                }
            }
        }

        let structured_status = chain_env
            .get("RESOLVE_DNS_STATUS")
            .await
            .map_err(|error| server_err!(ServerErrorCode::ProcessChainError, "{error}"))?
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let structured_authority = if matches!(
            structured_status.as_deref(),
            Some("authoritative_answer" | "authoritative_nodata" | "authoritative_nxdomain")
        ) {
            let value = chain_env
                .get("RESOLVE_DNS_AUTHORITY")
                .await
                .map_err(|error| server_err!(ServerErrorCode::ProcessChainError, "{error}"))?
                .ok_or_else(|| {
                    server_err!(
                        ServerErrorCode::ProcessChainError,
                        "structured authoritative DNS result has no authority metadata"
                    )
                })?;
            Some(Self::authority_from_collection_value(&value).await?)
        } else {
            None
        };

        match structured_status.as_deref() {
            Some("temporary_failure") => {
                return self.response_code_to_buffer(request, ResponseCode::ServFail);
            }
            Some("authoritative_nxdomain") => {
                return self.authoritative_negative_response_to_buffer(
                    request,
                    ResponseCode::NXDomain,
                    structured_authority
                        .as_ref()
                        .expect("authority parsed above"),
                );
            }
            Some("authoritative_nodata") => {
                let authority = structured_authority
                    .as_ref()
                    .expect("authority parsed above");
                if let Some(response) =
                    self.authoritative_special_response(request, &reqeust_info, authority)
                {
                    return response;
                }
                return self.authoritative_negative_response_to_buffer(
                    request,
                    ResponseCode::NoError,
                    authority,
                );
            }
            Some("authoritative_answer") => {
                let authority = structured_authority
                    .as_ref()
                    .expect("authority parsed above");
                if let Some(response) =
                    self.authoritative_special_response(request, &reqeust_info, authority)
                {
                    return response;
                }
            }
            Some(other) => {
                return Err(server_err!(
                    ServerErrorCode::ProcessChainError,
                    "unknown structured DNS result status {}",
                    other
                ));
            }
            None => {}
        }
        if ret.is_control() {
            if ret.is_drop() {
                return Err(server_err!(ServerErrorCode::Rejected));
            } else if ret.is_reject() {
                return Err(server_err!(ServerErrorCode::Rejected));
            }

            if let Some(CommandControl::Return(ret)) = ret.as_control() {
                let value = if let CollectionValue::String(value) = &(ret.value) {
                    value
                } else {
                    return Err(server_err!(
                        ServerErrorCode::ProcessChainError,
                        "invalid process chain result"
                    ));
                };
                if let Some(list) = shlex::split(value.as_str()) {
                    if list.is_empty() {
                        let resp = chain_env
                            .get("RESOLVE_RESP")
                            .await
                            .map_err(|e| server_err!(ServerErrorCode::ProcessChainError, "{e}"))?;
                        if let Some(resp) = resp {
                            if let CollectionValue::Map(resp) = resp {
                                let provider_name = chain_env
                                    .get("RESOLVE_PROVIDER")
                                    .await
                                    .ok()
                                    .flatten()
                                    .and_then(|value| value.as_str().map(|s| s.to_string()))
                                    .unwrap_or_else(|| "process_chain".to_string());
                                let name_info =
                                    map_collection_to_nameinfo(&resp).await.map_err(|e| {
                                        server_err!(ServerErrorCode::ProcessChainError, "{e}")
                                    })?;
                                debug!(
                                    "dns query resolved by provider={}: name={} type={}",
                                    provider_name, name, record_type_str
                                );
                                return self
                                    .name_info_to_buffer(
                                        request,
                                        &reqeust_info,
                                        record_type_str.as_str(),
                                        name_info,
                                        structured_authority.as_ref(),
                                    )
                                    .await;
                            }
                        }
                    }
                }
            }
        }
        Err(server_err!(
            ServerErrorCode::ProcessChainError,
            "invalid process chain result"
        ))
    }

    async fn handle(
        &self,
        message_bytes: &[u8],
        src_addr: Option<String>,
        dst_addr: Option<String>,
        protocol: Protocol,
    ) -> ServerResult<Vec<u8>> {
        let mut decoder = BinDecoder::new(message_bytes);

        // Attempt to decode the message
        match MessageRequest::read(&mut decoder) {
            Ok(message) => {
                let addr = if let Some(src_addr) = src_addr.as_ref() {
                    match src_addr.parse::<SocketAddr>() {
                        Ok(src_addr) => src_addr,
                        Err(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                    }
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };

                let request = Request::new(message, addr, protocol);
                let request_info = request
                    .request_info()
                    .map_err(into_server_err!(ServerErrorCode::BadRequest))?;
                let query_name = request_info.query.name().to_string();
                let query_type = request_info.query.query_type().to_string();
                match self
                    .handle_request(&request, message_bytes, dst_addr.clone())
                    .await
                {
                    Ok(response) => Ok(response),
                    Err(e) => {
                        let response_code = match e.code() {
                            ServerErrorCode::NotFound => ResponseCode::NXDomain,
                            ServerErrorCode::Rejected => ResponseCode::Refused,
                            _ => ResponseCode::ServFail,
                        };
                        warn!(
                            "dns query failed: name={} type={} src={} response_code={:?} err={}",
                            query_name, query_type, addr, response_code, e
                        );
                        self.response_code_to_buffer(&request, response_code)
                    }
                }
            }
            Err(ProtoError { kind, .. }) if kind.as_form_error().is_some() => {
                // We failed to parse the request due to some issue in the message, but the header is available, so we can respond
                let (header, error) = kind
                    .into_form_error()
                    .expect("as form_error already confirmed this is a FormError");

                let mut buffer = Vec::with_capacity(512);
                let mut encoder = BinEncoder::new(&mut buffer);
                encoder.set_max_size(if protocol == Protocol::Udp {
                    512
                } else {
                    u16::MAX
                });
                message::emit_message_parts(
                    &header,
                    &mut CyfsQueriesEmitAndCount::new(),
                    &mut (Vec::<&Record>::new().into_iter()),
                    &mut (Vec::<&Record>::new().into_iter()),
                    &mut (Vec::<&Record>::new().into_iter()),
                    None,
                    &vec![],
                    &mut encoder,
                )
                .map_err(into_server_err!(ServerErrorCode::EncodeError))?;

                Ok(buffer)
            }
            Err(error) => Err(server_err!(ServerErrorCode::InvalidData, "request:Failed")),
        }
    }
}

#[async_trait::async_trait]
impl cyfs_gateway_lib::server::DatagramServer for ProcessChainDnsServer {
    async fn serve_datagram(&self, buf: &[u8], info: DatagramInfo) -> ServerResult<Vec<u8>> {
        let response = self
            .handle(buf, info.src_addr, info.dst_addr, Protocol::Udp)
            .await?;

        Ok(response)
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

#[async_trait::async_trait]
impl cyfs_gateway_lib::server::StreamServer for ProcessChainDnsServer {
    async fn serve_connection(
        &self,
        mut stream: Box<dyn AsyncStream>,
        info: StreamInfo,
    ) -> ServerResult<()> {
        let src_addr = info.src_addr.or(info.conn_src_addr);
        let dst_addr = info.dst_addr;
        let connection = format!(
            "{} -> {}",
            src_addr.as_deref().unwrap_or("unknown"),
            dst_addr.as_deref().unwrap_or("unknown")
        );

        loop {
            let mut length_bytes = [0u8; 2];
            match timeout(DNS_TCP_IDLE_TIMEOUT, stream.read(&mut length_bytes[..1])).await {
                Ok(Ok(0)) => {
                    debug!("dns tcp connection closed cleanly: {}", connection);
                    return Ok(());
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    return Err(server_err!(
                        ServerErrorCode::IOError,
                        "read dns tcp frame length from {} failed: {}",
                        connection,
                        err
                    ));
                }
                Err(_) => {
                    debug!(
                        "dns tcp connection idle for {:?}, closing: {}",
                        DNS_TCP_IDLE_TIMEOUT, connection
                    );
                    return Ok(());
                }
            }

            match timeout(
                DNS_TCP_IDLE_TIMEOUT,
                stream.read_exact(&mut length_bytes[1..]),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                    warn!("incomplete dns tcp frame length from {}", connection);
                    return Ok(());
                }
                Ok(Err(err)) => {
                    return Err(server_err!(
                        ServerErrorCode::IOError,
                        "read dns tcp frame length from {} failed: {}",
                        connection,
                        err
                    ));
                }
                Err(_) => {
                    warn!("dns tcp frame length timed out from {}", connection);
                    return Ok(());
                }
            }

            let message_len = u16::from_be_bytes(length_bytes) as usize;
            if message_len == 0 {
                warn!("rejecting zero-length dns tcp frame from {}", connection);
                return Ok(());
            }
            if message_len > DNS_TCP_MAX_MESSAGE_SIZE {
                warn!(
                    "rejecting oversized dns tcp frame from {}: {} bytes",
                    connection, message_len
                );
                return Ok(());
            }

            let mut message = vec![0u8; message_len];
            match timeout(DNS_TCP_IDLE_TIMEOUT, stream.read_exact(&mut message)).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                    warn!(
                        "incomplete dns tcp frame from {}: expected {} bytes",
                        connection, message_len
                    );
                    return Ok(());
                }
                Ok(Err(err)) => {
                    return Err(server_err!(
                        ServerErrorCode::IOError,
                        "read dns tcp frame from {} failed: {}",
                        connection,
                        err
                    ));
                }
                Err(_) => {
                    warn!(
                        "dns tcp frame body timed out from {}: expected {} bytes",
                        connection, message_len
                    );
                    return Ok(());
                }
            }

            let response = match self
                .handle(
                    message.as_slice(),
                    src_addr.clone(),
                    dst_addr.clone(),
                    Protocol::Tcp,
                )
                .await
            {
                Ok(response) => response,
                Err(err) => {
                    warn!(
                        "dns tcp request handling failed for {}: {}",
                        connection, err
                    );
                    return Err(err);
                }
            };
            let response_len = u16::try_from(response.len()).map_err(|_| {
                server_err!(
                    ServerErrorCode::EncodeError,
                    "dns tcp response for {} exceeds {} bytes",
                    connection,
                    DNS_TCP_MAX_MESSAGE_SIZE
                )
            })?;

            let write_result = timeout(DNS_TCP_IDLE_TIMEOUT, async {
                stream.write_all(&response_len.to_be_bytes()).await?;
                stream.write_all(response.as_slice()).await?;
                stream.flush().await
            })
            .await;
            match write_result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    return Err(server_err!(
                        ServerErrorCode::IOError,
                        "write dns tcp response to {} failed: {}",
                        connection,
                        err
                    ));
                }
                Err(_) => {
                    warn!("dns tcp response write timed out for {}", connection);
                    return Ok(());
                }
            }
        }
    }

    fn id(&self) -> String {
        self.id.clone()
    }
}

pub struct ProcessChainDnsServerFactory;

#[derive(Clone)]
pub struct DnsServerContext {
    pub server_mgr: ServerManagerWeakRef,
    pub tunnel_manager: TunnelManager,
    pub global_process_chains: GlobalProcessChainsRef,
    pub js_externals: JsExternalsManagerRef,
    pub global_collection_manager: GlobalCollectionManagerRef,
    pub inner_record_manager: InnerDnsRecordManagerRef,
}

impl DnsServerContext {
    pub fn new(
        server_mgr: ServerManagerWeakRef,
        tunnel_manager: TunnelManager,
        global_process_chains: GlobalProcessChainsRef,
        js_externals: JsExternalsManagerRef,
        global_collection_manager: GlobalCollectionManagerRef,
        inner_record_manager: InnerDnsRecordManagerRef,
    ) -> Self {
        Self {
            server_mgr,
            tunnel_manager,
            global_process_chains,
            js_externals,
            global_collection_manager,
            inner_record_manager,
        }
    }
}

impl ServerContext for DnsServerContext {
    fn get_server_type(&self) -> String {
        "dns".to_string()
    }
}

impl ProcessChainDnsServerFactory {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl ServerFactory for ProcessChainDnsServerFactory {
    async fn create(
        &self,
        config: Arc<dyn ServerConfig>,
        context: Option<ServerContextRef>,
    ) -> ServerResult<Vec<Server>> {
        let config = config
            .as_any()
            .downcast_ref::<DnsServerConfig>()
            .ok_or(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid dns server config"
            ))?;

        let context = context.ok_or(server_err!(
            ServerErrorCode::InvalidConfig,
            "dns server context is required"
        ))?;
        let context = context
            .as_ref()
            .as_any()
            .downcast_ref::<DnsServerContext>()
            .ok_or(server_err!(
                ServerErrorCode::InvalidConfig,
                "invalid dns server context"
            ))?;

        let server = Arc::new(
            ProcessChainDnsServer::create_server(
                config.id.clone(),
                context.server_mgr.clone(),
                context.tunnel_manager.clone(),
                Some(context.global_process_chains.clone()),
                Some(context.global_collection_manager.clone()),
                config.hook_point.clone(),
                context.inner_record_manager.clone(),
                Some(context.js_externals.clone()),
            )
            .await?,
        );
        Ok(vec![
            Server::Datagram(server.clone()),
            Server::Stream(server),
        ])
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct DnsServerConfig {
    pub id: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub hook_point: ProcessChainConfigs,
}

impl ServerConfig for DnsServerConfig {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn server_type(&self) -> String {
        "dns".to_string()
    }

    fn get_config_json(&self) -> String {
        serde_json::to_string(self).unwrap()
    }
}

#[cfg(test)]
#[path = "dns_server_tests.rs"]
mod tests;
