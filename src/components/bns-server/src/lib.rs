//! HTTP/kRPC server adapter for BNS contract processing.
//!
//! The upgraded BNS Server is a standard smart-contract processor: writes are
//! already-signed raw EVM transactions forwarded with `eth_sendRawTransaction`,
//! while reads come from the `bns-indexer` read projection. The legacy
//! centralized registry adapter is still available for old in-process tests
//! during migration.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use bns_client::{
    BnsAddressReq, BnsAuthorityKeyReq, BnsClientError, BnsClientResult, BnsDocumentReq,
    BnsDocumentVersionReq, BnsIndexerApi, BnsIndexerRpcHandler, BnsListEventsReq, BnsNamePage,
    BnsNameReq, BnsPrepareTxReq, BnsPrepareTxResp, BnsRpcEnvelope, BnsSubmitRawTxReq,
    BnsSubmitRawTxResp, BnsSystemInfo, BnsTxExecutionState, BnsTxHashReq, BnsTxState,
    BNS_INDEXER_RPC_PATH, BNS_SERVER_RPC_PATH, MAX_BNS_NAMES_PAGE_SIZE, METHOD_GET_AUTHORITY_KEY,
    METHOD_GET_AUTHORITY_SET, METHOD_GET_DOCUMENT_VERSION, METHOD_LATEST_CHECKPOINT,
    METHOD_LIST_EVENTS, METHOD_PREPARE_TX, METHOD_QUERY_NAMES_BY_ADDRESS, METHOD_QUERY_NAME_STATE,
    METHOD_QUERY_TX_STATE, METHOD_RESOLVE_DOCUMENT, METHOD_RESOLVE_OWNER, METHOD_SUBMIT_RAW_TX,
    METHOD_SYSTEM_INFO,
};
use bns_evm::{Address, BnsChainClient, EthRpcClient, TransactionLookup, B256};
use bns_indexer::{
    active_document_types_at, ensure_document_consistent,
    canonical_bns_name, canonical_doc_type, did_bns_from_name, is_top_level_name,
    name_from_did_bns, now_timestamp, parent_name, AliasKind, AuthorityKey, AuthoritySetState,
    BnsRegistryError, BnsRegistryResult, BnsRegistryStore, BnsRegistryStoreTx,
    CentralizedBnsIndexerHandler, CentralizedBnsRegistry, DocumentState, DocumentStatus,
    EventLogRecord, LogCheckpoint, NameState, NameStatus, OwnerResolution, OwnerSource, Principal,
    PrincipalKind, ResolveResult, SqliteBnsRegistryStore, DID_BNS_PREFIX, ZERO_HASH,
};
use bytes::Bytes;
use cyfs_gateway_lib::{
    hyper_serve_http, serve_http_by_rpc_handler, server_err, HttpServer, ServerError,
    ServerErrorCode, ServerResult, StreamInfo,
};
use http::{HeaderValue, Method, Response, StatusCode, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use kRPC::{RPCErrors, RPCHandler, RPCRequest, RPCResponse, RPCResult};
use log::warn;
use name_client::{document_content_hash, document_iat};
use name_lib::{DIDDocumentTrait, DeviceDocument, EncodedDocument, OwnerDocument, ZoneDocument, DID};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::task::JoinHandle;

pub type SqliteBnsIndexerHttpServer =
    BnsIndexerHttpServer<CentralizedBnsIndexerHandler<SqliteBnsRegistryStore>>;
pub type BnsServerHttpServer<T> = BnsContractHttpServer<T>;
pub type SqliteBnsServerHttpServer =
    BnsContractHttpServer<BnsContractServerHandler<SqliteBnsRegistryStore>>;

pub struct BnsContractServerHandler<S>
where
    S: BnsRegistryStore,
{
    store: S,
    chain_client: Arc<BnsChainClient>,
    contract_address: Option<String>,
    expected_chain_id: Option<u64>,
}

impl<S> BnsContractServerHandler<S>
where
    S: BnsRegistryStore,
{
    pub fn new(store: S, evm_rpc_endpoint: impl Into<String>) -> Self {
        Self {
            store,
            chain_client: Arc::new(BnsChainClient::new(evm_rpc_endpoint)),
            contract_address: None,
            expected_chain_id: None,
        }
    }

    pub fn new_with_chain_config(
        store: S,
        evm_rpc_endpoint: impl Into<String>,
        contract_address: impl Into<String>,
        chain_id: u64,
    ) -> Self {
        Self {
            store,
            chain_client: Arc::new(BnsChainClient::new(evm_rpc_endpoint)),
            contract_address: Some(contract_address.into()),
            expected_chain_id: Some(chain_id),
        }
    }

    pub fn new_with_chain_client(
        store: S,
        chain_client: Arc<BnsChainClient>,
        contract_address: impl Into<String>,
        chain_id: u64,
    ) -> Self {
        Self {
            store,
            chain_client,
            contract_address: Some(contract_address.into()),
            expected_chain_id: Some(chain_id),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn evm_rpc(&self) -> &EthRpcClient {
        self.chain_client.rpc()
    }

    pub fn chain_client(&self) -> &Arc<BnsChainClient> {
        &self.chain_client
    }
}

#[async_trait]
impl<S> BnsIndexerApi for BnsContractServerHandler<S>
where
    S: BnsRegistryStore + 'static,
{
    async fn system_info(&self) -> BnsClientResult<BnsSystemInfo> {
        let expected_chain_id = self
            .expected_chain_id
            .ok_or_else(|| BnsClientError::unsupported("BNS server chain_id is not configured"))?;
        let contract = self.contract_address.as_deref().ok_or_else(|| {
            BnsClientError::unsupported("BNS server contract_address is not configured")
        })?;
        let contract = match self.chain_client.contract_address() {
            Some(contract) => contract,
            None => Address::from_str(contract).map_err(|error| {
                BnsClientError::Serialization(format!("invalid BNS contract_address: {error}"))
            })?,
        };
        let actual_chain_id = self
            .chain_client
            .chain_id()
            .await
            .map_err(BnsClientError::from)?;
        if actual_chain_id != expected_chain_id {
            return Err(BnsClientError::Transport(format!(
                "BNS chain id mismatch: configured {expected_chain_id}, RPC returned {actual_chain_id}"
            )));
        }
        // Touch the projection store as part of readiness. An empty checkpoint is
        // valid for a fresh deployment; a store error is not.
        self.store
            .transact(|tx| tx.latest_checkpoint())
            .map_err(BnsClientError::from)?;
        Ok(BnsSystemInfo {
            ready: true,
            chain_id: actual_chain_id,
            contract_address: format!("{contract:#x}"),
        })
    }

    async fn query_name_state(&self, name: &str) -> BnsClientResult<Option<NameState>> {
        self.store
            .transact(|tx| projection_query_name_state(tx, name, now_timestamp()))
            .map_err(Into::into)
    }

    async fn resolve_owner(&self, name: &str) -> BnsClientResult<OwnerResolution> {
        self.store
            .transact(|tx| projection_resolve_owner(tx, name, now_timestamp()))
            .map_err(Into::into)
    }

    async fn get_authority_set(&self, name: &str) -> BnsClientResult<AuthoritySetState> {
        self.store
            .transact(|tx| {
                let name = canonical_bns_name(name)?;
                projection_authority_set(tx, &name)
            })
            .map_err(Into::into)
    }

    async fn get_authority_key(
        &self,
        name: &str,
        kid: &str,
    ) -> BnsClientResult<Option<AuthorityKey>> {
        self.store
            .transact(|tx| {
                let name = canonical_bns_name(name)?;
                tx.get_authority_key(&name, kid)
            })
            .map_err(Into::into)
    }

    async fn resolve_document(&self, name: &str, doc_type: &str) -> BnsClientResult<ResolveResult> {
        self.store
            .transact(|tx| projection_resolve_document(tx, name, doc_type, now_timestamp()))
            .map_err(Into::into)
    }

    async fn active_document_types(&self, name: &str) -> BnsClientResult<Vec<String>> {
        let now = now_timestamp();
        self.store.transact(|tx| {
            let name = canonical_bns_name(name)?;
            let raw = tx.get_name(&name)?.ok_or_else(|| BnsRegistryError::NameNotFound { name: name.clone() })?;
            let state = projection_materialize_name_state(tx, raw, now)?;
            active_document_types_at(tx, &name, state.status, now)
        }).map_err(Into::into)
    }

    async fn get_document_version(
        &self,
        name: &str,
        doc_type: &str,
        version: u64,
    ) -> BnsClientResult<Option<DocumentState>> {
        self.store
            .transact(|tx| {
                let name = canonical_bns_name(name)?;
                let doc_type = canonical_doc_type(doc_type)?;
                tx.get_document(&name, &doc_type, version)
            })
            .map_err(Into::into)
    }

    async fn query_names_by_address(
        &self,
        address: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> BnsClientResult<BnsNamePage> {
        if limit == 0 || limit > MAX_BNS_NAMES_PAGE_SIZE {
            return Err(BnsRegistryError::InvalidLimit {
                limit,
                max: MAX_BNS_NAMES_PAGE_SIZE,
            }
            .into());
        }
        let address = Address::from_str(address.trim()).map_err(|error| {
            BnsClientError::from(BnsRegistryError::InvalidAddress {
                address: address.to_string(),
                reason: error.to_string(),
            })
        })?;
        let address = format!("{address:#x}");
        self.store
            .transact(|tx| {
                let mut names =
                    tx.list_names_by_asset_owner(&address, cursor, limit.saturating_add(1))?;
                let has_more = names.len() > limit;
                if has_more {
                    names.truncate(limit);
                }
                let next_cursor = if has_more {
                    names.last().cloned()
                } else {
                    None
                };
                Ok(BnsNamePage { names, next_cursor })
            })
            .map_err(Into::into)
    }

    async fn query_tx_state(&self, tx_hash: &str) -> BnsClientResult<BnsTxState> {
        let hash = B256::from_str(tx_hash.trim()).map_err(|error| {
            BnsClientError::Serialization(format!("invalid tx_hash `{tx_hash}`: {error}"))
        })?;
        let canonical_hash = format!("{hash:#x}");
        let lookup = self
            .chain_client
            .transaction_lookup(hash)
            .await
            .map_err(BnsClientError::from)?;
        match lookup {
            TransactionLookup::Mined(receipt) => {
                let block_number = receipt.block_number;
                let confirmations = match block_number {
                    Some(block_number) => {
                        let latest_block = match self.chain_client.cached_latest_block() {
                            Some(head) => head.number.unwrap_or(0),
                            None => self
                                .chain_client
                                .block_number()
                                .await
                                .map_err(BnsClientError::from)?,
                        };
                        latest_block
                            .checked_sub(block_number)
                            .map_or(0, |depth| depth.saturating_add(1))
                    }
                    None => 0,
                };
                Ok(BnsTxState {
                    tx_hash: canonical_hash,
                    state: if receipt.status == Some(0) {
                        BnsTxExecutionState::Reverted
                    } else {
                        BnsTxExecutionState::Succeeded
                    },
                    block_number,
                    confirmations,
                })
            }
            TransactionLookup::Pending => Ok(BnsTxState {
                tx_hash: canonical_hash,
                state: BnsTxExecutionState::Pending,
                block_number: None,
                confirmations: 0,
            }),
            TransactionLookup::NotFound => Ok(BnsTxState {
                tx_hash: canonical_hash,
                state: BnsTxExecutionState::NotFound,
                block_number: None,
                confirmations: 0,
            }),
        }
    }

    async fn submit_raw_tx(&self, req: BnsSubmitRawTxReq) -> BnsClientResult<BnsSubmitRawTxResp> {
        let raw_tx = req.raw_tx_bytes()?;
        let tx_hash = self
            .chain_client
            .send_raw_transaction(&raw_tx)
            .await
            .map_err(BnsClientError::from)?;
        Ok(BnsSubmitRawTxResp {
            tx_hash: format!("{tx_hash:#x}"),
        })
    }

    async fn prepare_tx(&self, req: BnsPrepareTxReq) -> BnsClientResult<BnsPrepareTxResp> {
        let info = self.system_info().await?;
        let from = Address::from_str(req.from.trim()).map_err(|error| {
            BnsClientError::Serialization(format!("invalid transaction sender: {error}"))
        })?;
        let contract = Address::from_str(info.contract_address.as_str()).map_err(|error| {
            BnsClientError::Serialization(format!("invalid BNS contract_address: {error}"))
        })?;
        let calldata = req.calldata_bytes()?;
        let nonce = self
            .chain_client
            .transaction_count(from)
            .await
            .map_err(BnsClientError::from)?;
        let estimated_gas = self
            .chain_client
            .estimate_gas(from, contract, calldata.as_slice())
            .await
            .map_err(BnsClientError::from)?;
        let gas_buffer = estimated_gas / 5 + u64::from(estimated_gas % 5 != 0);
        let fees = self
            .chain_client
            .suggest_eip1559_fees()
            .await
            .map_err(BnsClientError::from)?;
        Ok(BnsPrepareTxResp {
            nonce,
            chain_id: info.chain_id,
            contract_address: info.contract_address,
            estimated_gas,
            gas_limit: estimated_gas.saturating_add(gas_buffer),
            max_fee_per_gas: fees.max_fee_per_gas,
            max_priority_fee_per_gas: fees.max_priority_fee_per_gas,
        })
    }

    async fn list_events(
        &self,
        from_seq: u64,
        limit: usize,
    ) -> BnsClientResult<Vec<EventLogRecord>> {
        self.store
            .transact(|tx| tx.list_events(from_seq, limit))
            .map_err(Into::into)
    }

    async fn latest_checkpoint(&self) -> BnsClientResult<Option<LogCheckpoint>> {
        self.store
            .transact(|tx| tx.latest_checkpoint())
            .map_err(Into::into)
    }
}

pub struct BnsContractServerRpcHandler<T: BnsIndexerApi>(pub T);

impl<T: BnsIndexerApi> BnsContractServerRpcHandler<T> {
    pub fn new(handler: T) -> Self {
        Self(handler)
    }
}

#[async_trait]
impl<T> RPCHandler for BnsContractServerRpcHandler<T>
where
    T: BnsIndexerApi,
{
    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        _ip_from: IpAddr,
    ) -> Result<RPCResponse, RPCErrors> {
        match req.method.as_str() {
            METHOD_SYSTEM_INFO => rpc_envelope_response(self.0.system_info().await, &req),
            METHOD_QUERY_NAME_STATE | "query_name_state" => {
                let parsed: BnsNameReq = parse_req(req.params.clone(), "BnsNameReq")?;
                rpc_envelope_response(self.0.query_name_state(&parsed.name).await, &req)
            }
            METHOD_RESOLVE_OWNER | "resolve_owner" => {
                let parsed: BnsNameReq = parse_req(req.params.clone(), "BnsNameReq")?;
                rpc_envelope_response(self.0.resolve_owner(&parsed.name).await, &req)
            }
            METHOD_GET_AUTHORITY_SET | "get_authority_set" => {
                let parsed: BnsNameReq = parse_req(req.params.clone(), "BnsNameReq")?;
                rpc_envelope_response(self.0.get_authority_set(&parsed.name).await, &req)
            }
            METHOD_GET_AUTHORITY_KEY | "get_authority_key" => {
                let parsed: BnsAuthorityKeyReq =
                    parse_req(req.params.clone(), "BnsAuthorityKeyReq")?;
                rpc_envelope_response(
                    self.0.get_authority_key(&parsed.name, &parsed.kid).await,
                    &req,
                )
            }
            METHOD_RESOLVE_DOCUMENT | "resolve_document" => {
                let parsed: BnsDocumentReq = parse_req(req.params.clone(), "BnsDocumentReq")?;
                rpc_envelope_response(
                    self.0
                        .resolve_document(&parsed.name, &parsed.doc_type)
                        .await,
                    &req,
                )
            }
            METHOD_GET_DOCUMENT_VERSION | "get_document_version" => {
                let parsed: BnsDocumentVersionReq =
                    parse_req(req.params.clone(), "BnsDocumentVersionReq")?;
                rpc_envelope_response(
                    self.0
                        .get_document_version(&parsed.name, &parsed.doc_type, parsed.version)
                        .await,
                    &req,
                )
            }
            METHOD_QUERY_NAMES_BY_ADDRESS | "query_names_by_address" | "query_by_addr" => {
                let parsed: BnsAddressReq = parse_req(req.params.clone(), "BnsAddressReq")?;
                rpc_envelope_response(
                    self.0
                        .query_names_by_address(
                            &parsed.address,
                            parsed.cursor.as_deref(),
                            parsed.limit,
                        )
                        .await,
                    &req,
                )
            }
            METHOD_QUERY_TX_STATE | "query_tx_state" => {
                let parsed: BnsTxHashReq = parse_req(req.params.clone(), "BnsTxHashReq")?;
                rpc_envelope_response(self.0.query_tx_state(&parsed.tx_hash).await, &req)
            }
            METHOD_SUBMIT_RAW_TX | "submit_raw_tx" => {
                let parsed: BnsSubmitRawTxReq = parse_req(req.params.clone(), "BnsSubmitRawTxReq")?;
                rpc_envelope_response(self.0.submit_raw_tx(parsed).await, &req)
            }
            METHOD_PREPARE_TX | "prepare_tx" => {
                let parsed: BnsPrepareTxReq = parse_req(req.params.clone(), "BnsPrepareTxReq")?;
                rpc_envelope_response(self.0.prepare_tx(parsed).await, &req)
            }
            METHOD_LIST_EVENTS | "list_events" => {
                let parsed: BnsListEventsReq = parse_req(req.params.clone(), "BnsListEventsReq")?;
                rpc_envelope_response(
                    self.0.list_events(parsed.from_seq, parsed.limit).await,
                    &req,
                )
            }
            METHOD_LATEST_CHECKPOINT | "latest_checkpoint" => {
                rpc_envelope_response(self.0.latest_checkpoint().await, &req)
            }
            _ => Err(RPCErrors::UnknownMethod(req.method.clone())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BnsIndexerHttpServerConfig {
    pub id: String,
    pub rpc_path: String,
    pub http_version: Version,
    pub http3_port: Option<u16>,
}

impl Default for BnsIndexerHttpServerConfig {
    fn default() -> Self {
        Self {
            id: "bns-indexer".to_string(),
            rpc_path: BNS_INDEXER_RPC_PATH.to_string(),
            http_version: Version::HTTP_11,
            http3_port: None,
        }
    }
}

impl BnsIndexerHttpServerConfig {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }

    pub fn with_rpc_path(mut self, rpc_path: impl Into<String>) -> Self {
        self.rpc_path = normalize_rpc_path(rpc_path.into());
        self
    }

    pub fn with_http_version(mut self, http_version: Version) -> Self {
        self.http_version = http_version;
        self
    }

    pub fn with_http3_port(mut self, http3_port: Option<u16>) -> Self {
        self.http3_port = http3_port;
        self
    }
}

pub struct BnsIndexerHttpServer<T>
where
    T: BnsIndexerApi,
{
    config: BnsIndexerHttpServerConfig,
    rpc_handler: BnsIndexerRpcHandler<T>,
}

impl<T> BnsIndexerHttpServer<T>
where
    T: BnsIndexerApi,
{
    pub fn new(handler: T) -> Self {
        Self::with_config(handler, BnsIndexerHttpServerConfig::default())
    }

    pub fn with_config(handler: T, mut config: BnsIndexerHttpServerConfig) -> Self {
        config.rpc_path = normalize_rpc_path(config.rpc_path);
        Self {
            config,
            rpc_handler: BnsIndexerRpcHandler::new(handler),
        }
    }

    pub fn config(&self) -> &BnsIndexerHttpServerConfig {
        &self.config
    }

    pub fn rpc_path(&self) -> &str {
        &self.config.rpc_path
    }

    pub fn rpc_handler(&self) -> &BnsIndexerRpcHandler<T> {
        &self.rpc_handler
    }
}

pub struct BnsContractHttpServer<T>
where
    T: BnsIndexerApi,
{
    config: BnsIndexerHttpServerConfig,
    rpc_handler: BnsContractServerRpcHandler<T>,
}

impl<T> BnsContractHttpServer<T>
where
    T: BnsIndexerApi,
{
    pub fn new(handler: T) -> Self {
        Self::with_config(
            handler,
            BnsIndexerHttpServerConfig::default().with_rpc_path(BNS_SERVER_RPC_PATH),
        )
    }

    pub fn with_config(handler: T, mut config: BnsIndexerHttpServerConfig) -> Self {
        if config.rpc_path == BNS_INDEXER_RPC_PATH {
            config.rpc_path = BNS_SERVER_RPC_PATH.to_string();
        }
        config.rpc_path = normalize_rpc_path(config.rpc_path);
        Self {
            config,
            rpc_handler: BnsContractServerRpcHandler::new(handler),
        }
    }

    pub fn config(&self) -> &BnsIndexerHttpServerConfig {
        &self.config
    }

    pub fn rpc_path(&self) -> &str {
        &self.config.rpc_path
    }

    pub fn rpc_handler(&self) -> &BnsContractServerRpcHandler<T> {
        &self.rpc_handler
    }
}

impl<S> BnsIndexerHttpServer<CentralizedBnsIndexerHandler<S>>
where
    S: BnsRegistryStore + 'static,
{
    pub fn from_registry(registry: Arc<CentralizedBnsRegistry<S>>) -> Self {
        Self::new(CentralizedBnsIndexerHandler::new(registry))
    }

    pub fn from_registry_with_config(
        registry: Arc<CentralizedBnsRegistry<S>>,
        config: BnsIndexerHttpServerConfig,
    ) -> Self {
        Self::with_config(CentralizedBnsIndexerHandler::new(registry), config)
    }
}

impl<S> BnsContractHttpServer<BnsContractServerHandler<S>>
where
    S: BnsRegistryStore + 'static,
{
    pub fn from_contract_store(store: S, evm_rpc_endpoint: impl Into<String>) -> Self {
        Self::from_contract_store_with_config(
            store,
            evm_rpc_endpoint,
            BnsIndexerHttpServerConfig::default().with_rpc_path(BNS_SERVER_RPC_PATH),
        )
    }

    pub fn from_contract_store_with_config(
        store: S,
        evm_rpc_endpoint: impl Into<String>,
        config: BnsIndexerHttpServerConfig,
    ) -> Self {
        Self::with_config(
            BnsContractServerHandler::new(store, evm_rpc_endpoint),
            config,
        )
    }

    pub fn from_contract_store_with_chain_config(
        store: S,
        evm_rpc_endpoint: impl Into<String>,
        contract_address: impl Into<String>,
        chain_id: u64,
    ) -> Self {
        Self::with_config(
            BnsContractServerHandler::new_with_chain_config(
                store,
                evm_rpc_endpoint,
                contract_address,
                chain_id,
            ),
            BnsIndexerHttpServerConfig::default().with_rpc_path(BNS_SERVER_RPC_PATH),
        )
    }

    pub fn from_contract_store_with_chain_client(
        store: S,
        chain_client: Arc<BnsChainClient>,
        contract_address: impl Into<String>,
        chain_id: u64,
    ) -> Self {
        Self::with_config(
            BnsContractServerHandler::new_with_chain_client(
                store,
                chain_client,
                contract_address,
                chain_id,
            ),
            BnsIndexerHttpServerConfig::default().with_rpc_path(BNS_SERVER_RPC_PATH),
        )
    }
}

impl SqliteBnsIndexerHttpServer {
    pub fn open_sqlite(path: impl AsRef<Path>) -> BnsRegistryResult<Self> {
        let registry = open_sqlite_registry(path)?;
        Ok(Self::from_registry(registry))
    }

    pub fn open_sqlite_with_config(
        path: impl AsRef<Path>,
        config: BnsIndexerHttpServerConfig,
    ) -> BnsRegistryResult<Self> {
        let registry = open_sqlite_registry(path)?;
        Ok(Self::from_registry_with_config(registry, config))
    }

    pub fn open_memory() -> BnsRegistryResult<Self> {
        let registry = Arc::new(CentralizedBnsRegistry::new(
            SqliteBnsRegistryStore::open_memory()?,
        ));
        Ok(Self::from_registry(registry))
    }
}

impl SqliteBnsServerHttpServer {
    pub fn open_sqlite_contract(
        path: impl AsRef<Path>,
        evm_rpc_endpoint: impl Into<String>,
    ) -> BnsRegistryResult<Self> {
        Ok(Self::from_contract_store(
            SqliteBnsRegistryStore::open(path)?,
            evm_rpc_endpoint,
        ))
    }

    pub fn open_sqlite_contract_with_config(
        path: impl AsRef<Path>,
        evm_rpc_endpoint: impl Into<String>,
        config: BnsIndexerHttpServerConfig,
    ) -> BnsRegistryResult<Self> {
        Ok(Self::from_contract_store_with_config(
            SqliteBnsRegistryStore::open(path)?,
            evm_rpc_endpoint,
            config,
        ))
    }

    pub fn open_memory_contract(evm_rpc_endpoint: impl Into<String>) -> BnsRegistryResult<Self> {
        Ok(Self::from_contract_store(
            SqliteBnsRegistryStore::open_memory()?,
            evm_rpc_endpoint,
        ))
    }
}

pub fn open_sqlite_registry(
    path: impl AsRef<Path>,
) -> BnsRegistryResult<Arc<CentralizedBnsRegistry<SqliteBnsRegistryStore>>> {
    Ok(Arc::new(CentralizedBnsRegistry::new(
        SqliteBnsRegistryStore::open(path)?,
    )))
}

#[async_trait]
impl<T> RPCHandler for BnsIndexerHttpServer<T>
where
    T: BnsIndexerApi + 'static,
{
    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
    ) -> Result<RPCResponse, RPCErrors> {
        self.rpc_handler.handle_rpc_call(req, ip_from).await
    }
}

#[async_trait]
impl<T> HttpServer for BnsIndexerHttpServer<T>
where
    T: BnsIndexerApi + 'static,
{
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let path = req.uri().path().to_string();

        // The DID resolver binding is dispatched before the rpc_path check,
        // otherwise `/1.0/identifiers/...` would fall into the 404 below.
        if let Some(identifier) = path.strip_prefix(DID_RESOLVER_PATH_PREFIX) {
            return serve_did_resolver_request(
                &self.rpc_handler.0,
                req.method(),
                identifier,
                req.uri().query(),
            )
            .await;
        }

        if req.method() == Method::OPTIONS && path == self.config.rpc_path {
            return response_with_cors(StatusCode::NO_CONTENT, "");
        }

        if req.method() == Method::GET && path == "/health" {
            return response_with_cors(StatusCode::OK, "ok");
        }

        if path != self.config.rpc_path {
            return response_with_cors(StatusCode::NOT_FOUND, "Not Found");
        }

        let mut response = serve_http_by_rpc_handler(req, info, self).await?;
        add_cors_headers(response.headers_mut());
        Ok(response)
    }

    fn id(&self) -> String {
        self.config.id.clone()
    }

    fn http_version(&self) -> Version {
        self.config.http_version
    }

    fn http3_port(&self) -> Option<u16> {
        self.config.http3_port
    }
}

#[async_trait]
impl<T> RPCHandler for BnsContractHttpServer<T>
where
    T: BnsIndexerApi + 'static,
{
    async fn handle_rpc_call(
        &self,
        req: RPCRequest,
        ip_from: IpAddr,
    ) -> Result<RPCResponse, RPCErrors> {
        self.rpc_handler.handle_rpc_call(req, ip_from).await
    }
}

#[async_trait]
impl<T> HttpServer for BnsContractHttpServer<T>
where
    T: BnsIndexerApi + 'static,
{
    async fn serve_request(
        &self,
        req: http::Request<BoxBody<Bytes, ServerError>>,
        info: StreamInfo,
    ) -> ServerResult<http::Response<BoxBody<Bytes, ServerError>>> {
        let path = req.uri().path().to_string();

        // The DID resolver binding is dispatched before the rpc_path check,
        // otherwise `/1.0/identifiers/...` would fall into the 404 below.
        if let Some(identifier) = path.strip_prefix(DID_RESOLVER_PATH_PREFIX) {
            return serve_did_resolver_request(
                &self.rpc_handler.0,
                req.method(),
                identifier,
                req.uri().query(),
            )
            .await;
        }

        if req.method() == Method::OPTIONS && path == self.config.rpc_path {
            return response_with_cors(StatusCode::NO_CONTENT, "");
        }

        if req.method() == Method::GET && path == "/health" {
            return response_with_cors(StatusCode::OK, "ok");
        }

        if path != self.config.rpc_path {
            return response_with_cors(StatusCode::NOT_FOUND, "Not Found");
        }

        let mut response = serve_http_by_rpc_handler(req, info, self).await?;
        add_cors_headers(response.headers_mut());
        Ok(response)
    }

    fn id(&self) -> String {
        self.config.id.clone()
    }

    fn http_version(&self) -> Version {
        self.config.http_version
    }

    fn http3_port(&self) -> Option<u16> {
        self.config.http3_port
    }
}

pub async fn bind_and_serve<A>(bind: A, server: Arc<dyn HttpServer>) -> ServerResult<()>
where
    A: ToSocketAddrs,
{
    let listener = TcpListener::bind(bind).await.map_err(|e| {
        server_err!(
            ServerErrorCode::BindFailed,
            "failed to bind bns-indexer server: {}",
            e
        )
    })?;
    serve_listener(listener, server).await
}

pub async fn serve_listener(
    listener: TcpListener,
    server: Arc<dyn HttpServer>,
) -> ServerResult<()> {
    loop {
        let (stream, remote_addr) = listener.accept().await.map_err(|e| {
            server_err!(
                ServerErrorCode::StreamError,
                "failed to accept bns-indexer connection: {}",
                e
            )
        })?;
        let server = server.clone();
        tokio::spawn(async move {
            let info = StreamInfo::new(remote_addr.to_string());
            if let Err(e) = hyper_serve_http(Box::new(stream), server, info).await {
                warn!("bns-indexer http connection failed: {}", e);
            }
        });
    }
}

pub struct BnsIndexerServerHandle {
    local_addr: SocketAddr,
    task: JoinHandle<ServerResult<()>>,
}

impl BnsIndexerServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}

pub fn spawn_listener(
    listener: TcpListener,
    server: Arc<dyn HttpServer>,
) -> ServerResult<BnsIndexerServerHandle> {
    let local_addr = listener.local_addr().map_err(|e| {
        server_err!(
            ServerErrorCode::InvalidConfig,
            "failed to read bns-indexer listener address: {}",
            e
        )
    })?;
    let task = tokio::spawn(serve_listener(listener, server));
    Ok(BnsIndexerServerHandle { local_addr, task })
}

// ---------------------------------------------------------------------------
// BuckyOS DID Resolver HTTP binding (buckyos-base doc/http_did_resolver_api.md)
//
// `GET /1.0/identifiers/{did}?type={doc_type}[&versionId={iat}|&versionTime={iat}]` answers with a
// W3C DID Resolution Result envelope carrying the `didDocumentMetadata.buckyos`
// extension block that `name-client`'s `BaseHttpProvider::resolve_published_state`
// parses. This resolver is only authoritative for `did:bns:*`.
// ---------------------------------------------------------------------------

/// Path prefix of the DID resolver binding: `GET /1.0/identifiers/{did}`.
pub const DID_RESOLVER_PATH_PREFIX: &str = "/1.0/identifiers/";

/// Doc type of a device-slot projection (`did:bns:<device>.<parent>` whose
/// subname is not registered on its own).
const DID_RESOLVER_DEVICE_DOC_TYPE: &str = "device";

const DID_RESOLUTION_CONTENT_TYPE: &str = "application/did-resolution+json";
const DID_DOCUMENT_CONTENT_TYPE_JSON: &str = "application/did+ld+json";
const DID_DOCUMENT_CONTENT_TYPE_JWT: &str = "application/did+jwt";

async fn serve_did_resolver_request<T: BnsIndexerApi>(
    api: &T,
    method: &Method,
    did: &str,
    query: Option<&str>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    if method == Method::OPTIONS {
        return response_with_cors(StatusCode::NO_CONTENT, "");
    }
    if method != Method::GET {
        return response_with_cors(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
    }

    if !did.starts_with("did:") {
        return did_resolution_error_response(
            StatusCode::BAD_REQUEST,
            "invalidDid",
            &format!("`{did}` is not a DID"),
        );
    }

    // Only did:bns is answered authoritatively; any other method gets the
    // NotApplicable envelope (404 without `buckyos.documentStatus`,
    // protocol §5) so clients treat it as "no opinion", not as Missing.
    if !did.starts_with(DID_BNS_PREFIX) {
        return did_resolution_not_applicable_response();
    }

    let name = match name_from_did_bns(did) {
        Ok(name) => name,
        Err(error) => {
            return did_resolution_error_response(
                StatusCode::BAD_REQUEST,
                "invalidDid",
                &error.to_string(),
            )
        }
    };

    let (doc_type, version) = match parse_did_resolver_query(query) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return did_resolution_error_response(
                StatusCode::BAD_REQUEST,
                "invalidRequest",
                &reason,
            )
        }
    };
    let explicit_type = doc_type.is_some();
    let doc_type = match doc_type.map(|value| canonical_doc_type(&value)).transpose() {
        Ok(value) => value,
        Err(error) => return did_resolution_error_response(
            StatusCode::BAD_REQUEST, "invalidDocType", &error.to_string(),
        ),
    };

    let (doc_type, warning) = match doc_type {
        Some(doc_type) => (doc_type, None),
        None => {
            let mut types = match api.active_document_types(&name).await {
                Ok(types) => types,
                Err(error) if error.is_registry_code("NAME_NOT_FOUND") => return
                    did_resolution_error_response(StatusCode::NOT_FOUND, "notFound", "BNS name is not registered"),
                Err(error) => return did_resolution_failure_response(did, "<default>", &error),
            };
            types.sort();
            types.dedup();
            match types.as_slice() {
                [] => {
                    return match api.query_name_state(&name).await {
                        Ok(Some(state)) if state.status == NameStatus::Tombstoned => did_resolution_json_response(
                            StatusCode::GONE, &json!({
                                "didResolutionMetadata": { "contentType": Value::Null, "error": Value::Null },
                                "didDocument": Value::Null,
                                "didDocumentMetadata": { "deactivated": true, "buckyos": { "documentStatus": "tombstoned" } },
                            }),
                        ),
                        Ok(_) => did_resolution_error_response(StatusCode::NOT_FOUND, "notFound", "BNS name has no active document types"),
                        Err(error) => did_resolution_failure_response(did, "<default>", &error),
                    };
                }
                [only] => (only.clone(), None),
                _ if types.iter().any(|value| value == "zone") => {
                    let warning = format!("multiple active document types ({}) default to zone", types.join(", "));
                    warn!("{did}: {warning}");
                    ("zone".to_string(), Some(warning))
                }
                _ => return did_resolution_error_response(StatusCode::BAD_REQUEST, "ambiguousDocType", "multiple active document types have no default; specify type"),
            }
        }
    };
    // Device-slot association validation is exclusive to explicit device queries.
    let resolved = if explicit_type {
        resolve_bns_identity(api, &name, &doc_type).await
    } else {
        api.resolve_document(&name, &doc_type).await
    };
    match resolved {
        Ok(result) => {
            let status = did_resolver_document_status(&result, now_timestamp());
            // A denied device mapping can carry dependency state with no body.
            // Preserve that negative/expired verdict; validate every body we serve.
            if status == DocumentStatus::Active || (status == DocumentStatus::Expired
                && !result.document_state.document.inline_document.is_empty()) {
                if let Err(reason) = validate_resolver_document(&name, &doc_type, &result) {
                    return did_resolution_invalid_response(&doc_type, &reason);
                }
                // A version query is answered against a readable current state;
                // any other type-level state answers it the same way as a current
                // query (protocol §4: documentStatus covers the whole type).
                if let Some(version) = version {
                    return match resolve_document_version(api, &name, &doc_type, &result, version).await {
                        Ok(selection) => did_resolution_version_response(
                            &doc_type, status, &result, version, &selection, warning.as_deref(),
                        ),
                        Err(error) => did_resolution_failure_response(did, &doc_type, &error),
                    };
                }
            }
            did_resolution_state_response_with_warning(&doc_type, status, Some(&result), warning.as_deref())
        }
        Err(error) if error.is_registry_code("INVALID_DOCUMENT")
            || error.is_registry_code("DOCUMENT_INCONSISTENT") => {
            did_resolution_invalid_response(&doc_type, &error.to_string())
        }
        // The projection reports "this (did, doc_type) was never published"
        // as an error; that is the authoritative Missing verdict of the
        // protocol (strong negative evidence), not a server failure. A
        // tombstoned name still overrides it: every doc_type under a
        // destroyed name must keep answering 410 tombstoned (protocol §4),
        // never flip back to a 404 that a later publish could overturn.
        Err(error) if error.is_registry_code("DOCUMENT_NOT_FOUND") => {
            match api.query_name_state(&name).await {
                Ok(Some(state)) if state.status == NameStatus::Tombstoned => {
                    did_resolution_state_response(&doc_type, DocumentStatus::Tombstoned, None)
                }
                Ok(_) => did_resolution_state_response(&doc_type, DocumentStatus::Missing, None),
                Err(error) => did_resolution_failure_response(did, &doc_type, &error),
            }
        }
        Err(error) if error.is_registry_code("NAME_NOT_FOUND") => {
            did_resolution_state_response(&doc_type, DocumentStatus::Missing, None)
        }
        Err(error)
            if error.is_registry_code("INVALID_NAME")
                || error.is_registry_code("INVALID_DOC_TYPE") =>
        {
            did_resolution_error_response(StatusCode::BAD_REQUEST, "invalidDid", &error.to_string())
        }
        // Anything else is a resolver/dependency failure and must surface as
        // 5xx — never as Missing/Revoked (protocol §5).
        Err(error) => did_resolution_failure_response(did, &doc_type, &error),
    }
}

fn validate_resolver_document(name: &str, doc_type: &str, result: &ResolveResult) -> Result<(), String> {
    let document = projected_document(result)?;
    ensure_document_consistent(name, doc_type, &result.document_state, &result.owner.effective_owner)
        .map_err(|error| error.to_string())?;
    // Custom slots can carry arbitrary published content. Built-in identities
    // must decode as the requested DID document; parse failures are not absence.
    if matches!(doc_type, "owner" | "zone" | "device") {
        let parsed = name_lib::parse_did_doc(document).map_err(|error| format!("cannot parse {doc_type} document: {error}"))?;
        let actual = parsed.get_doc_type();
        if actual.as_str() != doc_type {
            return Err(format!("document body is a {actual} document, requested {doc_type}"));
        }
        if parsed.get_id() != DID::new("bns", name) {
            return Err(format!("document id does not match requested did:bns:{name}"));
        }
    }
    Ok(())
}

async fn resolve_bns_identity<T: BnsIndexerApi>(
    api: &T,
    name: &str,
    doc_type: &str,
) -> BnsClientResult<ResolveResult> {
    // Only type=device projects a device slot. Zone queries must never
    // relabel a DeviceDocument as a ZoneDocument, including default queries.
    if doc_type != DID_RESOLVER_DEVICE_DOC_TYPE || !name.contains('.') {
        return api.resolve_document(name, doc_type).await;
    }
    let checkpoint = api.latest_checkpoint().await?;
    if api.query_name_state(name).await?.is_some() {
        return api.resolve_document(name, doc_type).await;
    }
    let (device_name, parent) = name.split_once('.').unwrap();
    if matches!(
        device_name,
        "zone" | "owner" | "boot" | "info" | "doc" | "profile"
    ) {
        return api.resolve_document(name, doc_type).await;
    }
    let result = api.resolve_document(parent, device_name).await?;
    match did_resolver_document_status(&result, now_timestamp()) {
        DocumentStatus::Active => {}
        DocumentStatus::Migrated => {
            return Ok(denied_device_resolution(&result, DocumentStatus::Missing));
        }
        _ => return Ok(result),
    }
    let zone_result = api.resolve_document(parent, "zone").await?;
    let owner_result = api.resolve_document(parent, "owner").await?;
    for dependency in [&zone_result, &owner_result] {
        if did_resolver_document_status(dependency, now_timestamp()) != DocumentStatus::Active {
            let status = match did_resolver_document_status(dependency, now_timestamp()) {
                DocumentStatus::Migrated => DocumentStatus::Missing,
                status => status,
            };
            return Ok(denied_device_resolution(dependency, status));
        }
    }
    let denied = validate_device_slot(
        name,
        device_name,
        parent,
        &result,
        &zone_result,
        &owner_result,
    );
    if api.resolve_document(parent, device_name).await? != result
        || api.resolve_document(parent, "zone").await? != zone_result
        || api.resolve_document(parent, "owner").await? != owner_result
        || api.query_name_state(name).await?.is_some()
        || api.latest_checkpoint().await? != checkpoint
    {
        return Err(BnsClientError::Transport(
            "BNS projection changed during device resolution".into(),
        ));
    }
    let denied = denied.map_err(|reason| BnsClientError::registry("INVALID_DOCUMENT", reason))?;
    Ok(match denied {
        Some((status, source)) => denied_device_resolution(source, status),
        None => result,
    })
}

fn denied_device_resolution(source: &ResolveResult, status: DocumentStatus) -> ResolveResult {
    let mut result = source.clone();
    result.document_state.document.inline_document.clear();
    result.status = status;
    result.alias_kind = AliasKind::None;
    result.alias_target_did.clear();
    result
}

/// Version query of the resolver binding (protocol §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VersionQuery {
    /// `versionId`: the published version whose iat is exactly this.
    Exact(u64),
    /// `versionTime`: the published version with the highest iat strictly before this.
    Closest(u64),
}

impl VersionQuery {
    /// The instant the answer describes: the documents a device slot depends on are
    /// taken as they were published just before it.
    fn boundary(self) -> u64 {
        match self {
            Self::Exact(iat) => iat.saturating_add(1),
            Self::Closest(before) => before,
        }
    }
}

struct SelectedVersion {
    /// The current resolution with the selected version as its document.
    result: ResolveResult,
    iat: u64,
    document: EncodedDocument,
}

/// A version query's answer. A version that would be selected but does not validate
/// (revoked by the owner's cut-off or the name's `min_document_iat`, or inconsistent)
/// is not counted as published; `rejected` says why.
#[derive(Default)]
struct VersionSelection {
    selected: Option<SelectedVersion>,
    /// Device slots: the parent's documents the selected device document was checked with.
    slot_versions: Option<Value>,
    rejected: Option<String>,
}

impl VersionSelection {
    fn checked(selected: SelectedVersion, verdict: Result<(), String>) -> Self {
        match verdict {
            Ok(()) => Self { selected: Some(selected), ..Self::default() },
            Err(reason) => Self {
                rejected: Some(format!(
                    "version {} (iat {}) is not counted as published: {reason}",
                    selected.result.document_state.version, selected.iat
                )),
                ..Self::default()
            },
        }
    }
}

/// Walks back from the current version along `previous_version`. A revocation marker
/// ends the walk, and so does the first version of a lineage: versions before either
/// are no longer published.
async fn select_document_version<T: BnsIndexerApi>(
    api: &T,
    current: &ResolveResult,
    query: VersionQuery,
) -> BnsClientResult<Option<SelectedVersion>> {
    let mut selected: Option<SelectedVersion> = None;
    let mut next = Some(current.document_state.clone());
    while let Some(state) = next.take() {
        if state.status == DocumentStatus::Revoked {
            break;
        }
        let candidate = (state.status == DocumentStatus::Active)
            .then(|| state_document(&state).ok())
            .flatten()
            .and_then(|document| document_iat(&document).map(|iat| (iat, document)));
        if let Some((iat, document)) = candidate {
            let wanted = match query {
                VersionQuery::Exact(target) => iat == target,
                VersionQuery::Closest(before) => {
                    iat < before && selected.as_ref().map_or(true, |found| iat > found.iat)
                }
            };
            if wanted {
                let mut result = current.clone();
                result.document_state = state.clone();
                selected = Some(SelectedVersion { result, iat, document });
                if matches!(query, VersionQuery::Exact(_)) {
                    break;
                }
            }
        }
        if state.previous_version == 0 || state.previous_version >= state.version {
            break;
        }
        next = api
            .get_document_version(&state.name, &state.doc_type, state.previous_version)
            .await?;
    }
    Ok(selected)
}

async fn resolve_document_version<T: BnsIndexerApi>(
    api: &T,
    name: &str,
    doc_type: &str,
    current: &ResolveResult,
    query: VersionQuery,
) -> BnsClientResult<VersionSelection> {
    // A device slot is projected from its parent's document of the device's name.
    if doc_type == DID_RESOLVER_DEVICE_DOC_TYPE && current.document_state.name != name {
        return resolve_device_slot_version(api, name, current, query).await;
    }
    Ok(match select_document_version(api, current, query).await? {
        Some(selected) => {
            let verdict = validate_resolver_document(name, doc_type, &selected.result);
            VersionSelection::checked(selected, verdict)
        }
        None => VersionSelection::default(),
    })
}

/// The device document is taken at the queried version and the Zone document as it
/// was published before the same instant; the owner document is the current one, as
/// its `valid_iat` is the revocation cut-off.
async fn resolve_device_slot_version<T: BnsIndexerApi>(
    api: &T,
    name: &str,
    device: &ResolveResult,
    query: VersionQuery,
) -> BnsClientResult<VersionSelection> {
    let parent = device.document_state.name.clone();
    let device_name = device.document_state.doc_type.clone();
    let checkpoint = api.latest_checkpoint().await?;
    let zone_current = api.resolve_document(&parent, "zone").await?;
    let owner = api.resolve_document(&parent, "owner").await?;
    let mut selection = VersionSelection::default();
    if let Some(selected) = select_document_version(api, device, query).await? {
        let zone = select_document_version(api, &zone_current, VersionQuery::Closest(query.boundary())).await?;
        let version_of = |result: &ResolveResult, iat: Option<u64>| {
            json!({"registryVersion": result.document_state.version, "documentVersion": iat})
        };
        let slot_versions = json!({
            "device": version_of(&selected.result, Some(selected.iat)),
            "zone": zone.as_ref().map(|zone| version_of(&zone.result, Some(zone.iat))),
            "owner": version_of(&owner, projected_document(&owner).ok().and_then(|doc| document_iat(&doc))),
        });
        let verdict = match zone.as_ref() {
            None => Err("no Zone document was published before it".to_string()),
            Some(zone) => validate_resolver_document(name, DID_RESOLVER_DEVICE_DOC_TYPE, &selected.result)
                .and_then(|()| validate_device_slot(name, &device_name, &parent, &selected.result, &zone.result, &owner))
                .and_then(|denied| match denied {
                    None => Ok(()),
                    Some((status, source)) => Err(format!(
                        "{} by the {} document",
                        status.as_str(),
                        source.document_state.doc_type
                    )),
                }),
        };
        selection = VersionSelection::checked(selected, verdict);
        selection.slot_versions = Some(slot_versions);
    }
    if api.resolve_document(&parent, &device_name).await? != *device
        || api.resolve_document(&parent, "zone").await? != zone_current
        || api.resolve_document(&parent, "owner").await? != owner
        || api.latest_checkpoint().await? != checkpoint
    {
        return Err(BnsClientError::Transport(
            "BNS projection changed during device resolution".into(),
        ));
    }
    Ok(selection)
}

fn projected_document(result: &ResolveResult) -> Result<EncodedDocument, String> {
    state_document(&result.document_state)
}

fn state_document(state: &DocumentState) -> Result<EncodedDocument, String> {
    if bns_client::sha256_hex(&state.document.inline_document) != state.document.content_hash {
        return Err("BNS inline content does not match its published hash".into());
    }
    match decode_inline_document(&state.document.inline_document).0 {
        Some(Value::String(jwt)) => Ok(EncodedDocument::Jwt(jwt)),
        Some(value) => Ok(EncodedDocument::JsonLd(value)),
        None => Err("BNS document has no inline content".into()),
    }
}

fn decode_owner_signed<D: DIDDocumentTrait>(
    encoded: &EncodedDocument,
    owner: &OwnerDocument,
) -> Result<D, String> {
    let mut kids = vec![None];
    let historical = owner.get_historical_keys();
    kids.extend(historical.iter().map(|(kid, _)| Some(kid.as_str())));
    for kid in kids {
        if let Some((key, _)) = owner.get_auth_key(kid) {
            if let Ok(document) = D::decode(encoded, Some(&key)) {
                return Ok(document);
            }
        }
    }
    Err("BNS document signature does not match current owner keys".into())
}

fn validate_device_slot<'a>(
    name: &str,
    device_name: &str,
    parent: &str,
    device_result: &'a ResolveResult,
    zone_result: &'a ResolveResult,
    owner_result: &'a ResolveResult,
) -> Result<Option<(DocumentStatus, &'a ResolveResult)>, String> {
    let parent_did = DID::new("bns", parent);
    let requested = DID::new("bns", name);
    let owner = OwnerDocument::decode(&projected_document(owner_result)?, None)
        .map_err(|e| e.to_string())?;
    if owner.id != parent_did || owner.name != parent {
        return Err("BNS device owner identity mismatch".into());
    }
    owner
        .get_auth_key(None)
        .ok_or("BNS owner authentication key missing")?;
    let device_encoded = projected_document(device_result)?;
    let zone_encoded = projected_document(zone_result)?;
    if !matches!(device_encoded, EncodedDocument::Jwt(_))
        || !matches!(zone_encoded, EncodedDocument::Jwt(_))
    {
        return Err("BNS device mapping requires signed Device and Zone JWTs".into());
    }
    let device = DeviceDocument::decode(&device_encoded, None).map_err(|e| e.to_string())?;
    let zone = ZoneDocument::decode(&zone_encoded, None).map_err(|e| e.to_string())?;
    if device.id != requested
        || device.name != device_name
        || device.owner != parent_did
        || device.zone_did.as_ref() != Some(&parent_did)
        || zone.id != parent_did
        || zone.owner != parent_did
    {
        return Err("BNS device/zone identity or owner mismatch".into());
    }
    if owner.valid_iat.is_some_and(|cutoff| device.iat <= cutoff || zone.iat <= cutoff) {
        return Ok(Some((DocumentStatus::Revoked, owner_result)));
    }
    if device.iat < device_result.name_state.min_document_iat {
        return Ok(Some((DocumentStatus::Revoked, device_result)));
    }
    if zone.iat < zone_result.name_state.min_document_iat {
        return Ok(Some((DocumentStatus::Revoked, zone_result)));
    }
    for (exp, source) in [
        (owner.exp, owner_result),
        (device.exp, device_result),
        (zone.exp, zone_result),
    ] {
        if exp <= now_timestamp() {
            return Ok(Some((DocumentStatus::Expired, source)));
        }
    }
    if device.iat > now_timestamp() + 300 || zone.iat > now_timestamp() + 300 {
        return Err("BNS device/zone issuance time is in the future".into());
    }
    decode_owner_signed::<DeviceDocument>(&device_encoded, &owner)?;
    decode_owner_signed::<ZoneDocument>(&zone_encoded, &owner)?;
    let member = zone
        .devices
        .get(device_name)
        .ok_or("Device is not a member of the published Zone")?;
    if member.id != requested
        || member.name != device_name
        || member.owner != parent_did
        || member.zone_did.as_ref() != Some(&parent_did)
        || device
            .get_exchange_key(None)
            .and_then(|(_, key)| name_lib::jwk_to_ed25519_pk(&key).ok())
            .is_none()
    {
        return Err("BNS Zone membership or device authentication key mismatch".into());
    }
    let value = serde_json::to_value(&device).map_err(|e| e.to_string())?;
    let selected_key = value["verificationMethod"][0]["id"]
        .as_str().ok_or("Device exchange key id missing")?;
    let absolute_key = if selected_key.starts_with('#') {
        format!("{}{selected_key}", requested.to_string())
    } else {
        selected_key.to_string()
    };
    if !value["authentication"].as_array().is_some_and(|refs| {
        refs.iter().any(|key| key.as_str() == Some(selected_key)
            || key.as_str() == Some(absolute_key.as_str()))
    }) {
        return Err("Device exchange key is not authorized for authentication".into());
    }
    for method in value["verificationMethod"]
        .as_array()
        .ok_or("Device verificationMethod missing")?
    {
        if method["controller"].as_str() != Some(requested.to_string().as_str()) {
            return Err("Device key controller does not match its DID".into());
        }
    }
    Ok(None)
}

fn did_resolution_failure_response(
    did: &str,
    doc_type: &str,
    error: &BnsClientError,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    warn!("did resolver dependency failure for {did}#{doc_type}: {error}");
    let status = match error {
        BnsClientError::Transport(_) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    did_resolution_error_response(status, "internalError", &error.to_string())
}

fn parse_did_resolver_query(query: Option<&str>) -> Result<(Option<String>, Option<VersionQuery>), String> {
    let mut doc_type = None;
    let mut version = None;
    for pair in query
        .unwrap_or("")
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        match key {
            "type" => {
                if doc_type.is_some() { return Err("query parameter `type` must occur once".into()); }
                doc_type = Some(value.to_string());
            }
            "versionId" | "versionTime" => {
                if version.is_some() {
                    return Err("versionId and versionTime are mutually exclusive and must occur once".into());
                }
                let iat = value.parse::<u64>().map_err(|_| {
                    format!("query parameter `{key}` must be a unix timestamp, got `{value}`")
                })?;
                version = Some(if key == "versionId" {
                    VersionQuery::Exact(iat)
                } else {
                    VersionQuery::Closest(iat)
                });
            }
            _ => {}
        }
    }
    Ok((doc_type, version))
}

/// Map the projection result onto the protocol's `documentStatus` state
/// machine (protocol §4).
fn did_resolver_document_status(result: &ResolveResult, now: u64) -> DocumentStatus {
    // A tombstoned name takes every document down with it, regardless of the
    // per-document status stored before the name was destroyed.
    if result.name_state.status == NameStatus::Tombstoned {
        return DocumentStatus::Tombstoned;
    }
    if result.status != DocumentStatus::Active {
        return result.status;
    }
    if result.alias_kind == AliasKind::MigratedTo {
        // A migrated answer must always carry its migrationTarget (protocol
        // §4), so an alias row whose target is not a DID cannot be served as
        // migrated; it degrades to the underlying document status instead.
        if result.alias_target_did.starts_with("did:") {
            return DocumentStatus::Migrated;
        }
        warn!(
            "MigratedTo alias on `{}` has non-DID target `{}`; ignoring the alias",
            result.name_state.name, result.alias_target_did
        );
    }
    let status = result.effective_status_at(now);
    if status == DocumentStatus::Expired {
        // Registration lapsed or the document outlived its own validity
        // window. The chain has no timers, so this must be derived at read
        // time; expired stays 200 + last known content and the fallback
        // decision belongs to client policy.
        return status;
    }
    DocumentStatus::Active
}

/// Build the DID Resolution Result envelope for an authoritative BNS answer.
/// `result` is `None` when the verdict came from a NameNotFound /
/// DocumentNotFound error, i.e. an authoritative Missing (or Tombstoned, for
/// unpublished doc_types under a destroyed name) without projection state to
/// describe.
fn did_resolution_state_response(
    doc_type: &str,
    status: DocumentStatus,
    result: Option<&ResolveResult>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    did_resolution_state_response_with_warning(doc_type, status, result, None)
}

fn did_resolution_state_response_with_warning(
    doc_type: &str,
    status: DocumentStatus,
    result: Option<&ResolveResult>,
    warning: Option<&str>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    let (http_status, envelope) = did_resolution_envelope(doc_type, status, result, warning);
    did_resolution_json_response(http_status, &envelope)
}

/// Protocol §7.1/§7.2: the type-level state and the current version as for a current
/// query, plus `selectedVersion`; `didDocument` is the selected version.
fn did_resolution_version_response(
    doc_type: &str,
    status: DocumentStatus,
    current: &ResolveResult,
    query: VersionQuery,
    selection: &VersionSelection,
    warning: Option<&str>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    let (http_status, mut envelope) = did_resolution_envelope(doc_type, status, Some(current), warning);
    let (document, content_type) = selection
        .selected
        .as_ref()
        .map(|selected| decode_inline_document(&selected.result.document_state.document.inline_document))
        .unwrap_or((None, None));
    envelope["didDocument"] = document.unwrap_or(Value::Null);
    envelope["didResolutionMetadata"]["contentType"] = json!(content_type);
    let selected_version = match (selection.selected.as_ref(), query) {
        (Some(selected), _) => json!({
            "iat": selected.iat,
            "docHash": document_content_hash(&selected.document),
            "published": true,
            "registryVersion": selected.result.document_state.version,
        }),
        (None, VersionQuery::Exact(iat)) => json!({"iat": iat, "published": false}),
        (None, VersionQuery::Closest(_)) => Value::Null,
    };
    let buckyos = &mut envelope["didDocumentMetadata"]["buckyos"];
    buckyos["selectedVersion"] = selected_version;
    if matches!(query, VersionQuery::Closest(_)) {
        buckyos["boundaryConfirmed"] = json!(true);
    }
    if let Some(slot_versions) = selection.slot_versions.as_ref() {
        buckyos["slotVersions"] = slot_versions.clone();
    }
    if let Some(rejected) = selection.rejected.as_ref() {
        let warnings = envelope["didResolutionMetadata"]["warnings"].take();
        let mut warnings = warnings.as_array().cloned().unwrap_or_default();
        warnings.push(json!(rejected));
        envelope["didResolutionMetadata"]["warnings"] = Value::Array(warnings);
    }
    did_resolution_json_response(http_status, &envelope)
}

fn did_resolution_envelope(
    doc_type: &str,
    status: DocumentStatus,
    result: Option<&ResolveResult>,
    warning: Option<&str>,
) -> (StatusCode, Value) {
    let http_status = match status {
        DocumentStatus::Active | DocumentStatus::Expired | DocumentStatus::Migrated => {
            StatusCode::OK
        }
        DocumentStatus::Missing => StatusCode::NOT_FOUND,
        DocumentStatus::Revoked | DocumentStatus::Tombstoned => StatusCode::GONE,
    };
    let deactivated = matches!(status, DocumentStatus::Revoked | DocumentStatus::Tombstoned);
    let document_version = result
        .and_then(|result| projected_document(result).ok())
        .and_then(|document| document_iat(&document));

    // Only readable states expose the document content; revoked/tombstoned
    // answers keep `didDocument` null so stale content cannot outlive a 410.
    let (did_document, document_content_type) = match (status, result) {
        (
            DocumentStatus::Active | DocumentStatus::Expired | DocumentStatus::Migrated,
            Some(result),
        ) => decode_inline_document(&result.document_state.document.inline_document),
        _ => (None, None),
    };

    // Only the fields of the trimmed protocol table are emitted; the old
    // draft's previousVersion / lineageEpoch / ownerSource / authorityRoot /
    // nextVersionId / canonicalId / equivalentId are no longer consumed by
    // any client and stay off the wire.
    let mut buckyos = Map::new();
    buckyos.insert("docType".to_string(), json!(doc_type));
    buckyos.insert("documentStatus".to_string(), json!(status.as_str()));
    if let Some(iat) = document_version {
        buckyos.insert("documentVersion".to_string(), json!(iat));
        // An expired publication must not advertise an active current anchor.
        if status == DocumentStatus::Active {
            buckyos.insert("latestIat".to_string(), json!(iat));
        }
    }
    if let Some(result) = result {
        buckyos.insert("sourceName".to_string(), json!(result.document_state.name));
        buckyos.insert("sourceDocType".to_string(), json!(result.document_state.doc_type));
        buckyos.insert("sourceContentHash".to_string(), json!(result.document_state.document.content_hash));
        buckyos.insert("sourceDocumentStatus".to_string(), json!(result.document_state.status.as_str()));
        if did_document.is_some() {
            if let Ok(document) = projected_document(result) {
                buckyos.insert("docHash".to_string(), json!(document_content_hash(&document)));
            }
        }
        // Version 0 is the "never published" placeholder, not a real version.
        if result.document_state.version != 0 {
            buckyos.insert(
                "registryVersion".to_string(),
                json!(result.document_state.version),
            );
        }
        buckyos.insert(
            "authoritySeq".to_string(),
            json!(result.owner.authority_seq),
        );
        if let Some(owner_did) = principal_did_string(&result.owner.effective_owner) {
            buckyos.insert("effectiveOwner".to_string(), json!(owner_did));
        }
        // `did_resolver_document_status` only reports Migrated when the alias
        // target is a DID, so the mandatory migrationTarget is always usable.
        if status == DocumentStatus::Migrated {
            buckyos.insert(
                "migrationTarget".to_string(),
                json!(result.alias_target_did),
            );
        }
    }

    let mut metadata = Map::new();
    if let Some(iat) = document_version {
        metadata.insert("versionId".to_string(), json!(iat.to_string()));
    }
    metadata.insert("deactivated".to_string(), json!(deactivated));
    metadata.insert("buckyos".to_string(), Value::Object(buckyos));

    let mut envelope = json!({
        "didResolutionMetadata": {
            "contentType": document_content_type,
            "error": if http_status == StatusCode::NOT_FOUND {
                json!("notFound")
            } else {
                Value::Null
            },
        },
        "didDocument": did_document,
        "didDocumentMetadata": Value::Object(metadata),
    });
    if let Some(warning) = warning {
        envelope["didResolutionMetadata"]["warnings"] = json!([warning]);
    }
    (http_status, envelope)
}

/// `DocumentRef.inline_document` is raw bytes: JSON documents come out as a
/// JSON value (`application/did+ld+json`), anything else that is valid UTF-8
/// is assumed to be a JWT string (`application/did+jwt`). v1 of the protocol
/// only supports inline documents — no external content-hash fetching.
fn decode_inline_document(inline_document: &[u8]) -> (Option<Value>, Option<&'static str>) {
    if inline_document.is_empty() {
        return (None, None);
    }
    if let Ok(value) = serde_json::from_slice::<Value>(inline_document) {
        let content_type = if value.is_string() {
            DID_DOCUMENT_CONTENT_TYPE_JWT
        } else {
            DID_DOCUMENT_CONTENT_TYPE_JSON
        };
        return (Some(value), Some(content_type));
    }
    match std::str::from_utf8(inline_document) {
        Ok(text) => (
            Some(Value::String(text.trim().to_string())),
            Some(DID_DOCUMENT_CONTENT_TYPE_JWT),
        ),
        Err(_) => (None, None),
    }
}

/// Map an internal principal to the public DID string of
/// `buckyos.effectiveOwner`. Chain accounts have no agreed-upon DID form yet
/// (did:pkh is not wired through name-client), so they are omitted rather
/// than leaking the internal principal encoding.
/// TODO: define a DID form for chain-account owners.
fn principal_did_string(principal: &Principal) -> Option<String> {
    match principal.kind {
        PrincipalKind::BnsName => did_bns_from_name(&principal.value).ok(),
        PrincipalKind::ChainAccount | PrincipalKind::Unset => None,
    }
}

/// Protocol §5 NotApplicable: reuse 404 but omit `buckyos.documentStatus`,
/// so clients map the answer to "no opinion" instead of the strong Missing.
fn did_resolution_not_applicable_response() -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    did_resolution_json_response(
        StatusCode::NOT_FOUND,
        &json!({
            "didResolutionMetadata": { "contentType": Value::Null, "error": "notApplicable" },
            "didDocument": Value::Null,
            "didDocumentMetadata": {},
        }),
    )
}

fn did_resolution_invalid_response(
    doc_type: &str,
    reason: &str,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    did_resolution_json_response(StatusCode::OK, &json!({
        "didResolutionMetadata": { "contentType": Value::Null, "error": Value::Null },
        "didDocument": Value::Null,
        "didDocumentMetadata": {
            "deactivated": false,
            "buckyos": { "docType": doc_type, "documentStatus": "invalid", "reason": reason },
        },
    }))
}

fn did_resolution_error_response(
    status: StatusCode,
    error: &str,
    message: &str,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    did_resolution_json_response(
        status,
        &json!({
            "didResolutionMetadata": {
                "contentType": Value::Null,
                "error": error,
                "errorMessage": message,
            },
            "didDocument": Value::Null,
            "didDocumentMetadata": {},
        }),
    )
}

fn did_resolution_json_response(
    status: StatusCode,
    envelope: &Value,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    let body = serde_json::to_vec(envelope).map_err(|e| {
        server_err!(
            ServerErrorCode::EncodeError,
            "failed to encode DID resolution result: {}",
            e
        )
    })?;
    let mut response = Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, DID_RESOLUTION_CONTENT_TYPE)
        // Protocol §2: the resolver controls cache TTL so a stale 200/404 can
        // never outlive a later Revoked/Tombstoned verdict. 200/404/410 are
        // all heuristically cacheable by default (RFC 9111), so opt out
        // entirely until a validator-based story exists.
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(full_body(body.into()))
        .map_err(|e| {
            server_err!(
                ServerErrorCode::EncodeError,
                "failed to build DID resolution response: {}",
                e
            )
        })?;
    add_cors_headers(response.headers_mut());
    Ok(response)
}

fn normalize_rpc_path(path: String) -> String {
    let trimmed = path.trim_end_matches('/');
    let normalized = if trimmed.is_empty() {
        BNS_INDEXER_RPC_PATH.to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if normalized == "/" {
        BNS_INDEXER_RPC_PATH.to_string()
    } else {
        normalized
    }
}

fn response_with_cors(
    status: StatusCode,
    body: impl Into<Bytes>,
) -> ServerResult<Response<BoxBody<Bytes, ServerError>>> {
    let mut response = Response::builder()
        .status(status)
        .body(full_body(body.into()))
        .map_err(|e| {
            server_err!(
                ServerErrorCode::EncodeError,
                "failed to build bns-indexer response: {}",
                e
            )
        })?;
    add_cors_headers(response.headers_mut());
    Ok(response)
}

fn full_body(body: Bytes) -> BoxBody<Bytes, ServerError> {
    Full::new(body).map_err(|never| match never {}).boxed()
}

fn add_cors_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        http::header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        http::header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Content-Type, Authorization"),
    );
    headers.insert(
        http::header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("86400"),
    );
}

fn parse_req<T: DeserializeOwned>(value: Value, type_name: &str) -> Result<T, RPCErrors> {
    serde_json::from_value(value)
        .map_err(|e| RPCErrors::ParseRequestError(format!("Failed to parse {}: {}", type_name, e)))
}

fn rpc_envelope_response<T: Serialize>(
    result: BnsClientResult<T>,
    req: &RPCRequest,
) -> Result<RPCResponse, RPCErrors> {
    let envelope = match result {
        Ok(value) => BnsRpcEnvelope::success(value),
        Err(error) => BnsRpcEnvelope::failure(error),
    };
    let value = serde_json::to_value(envelope).map_err(|e| {
        RPCErrors::ParserResponseError(format!("Failed to serialize BNS RPC envelope: {}", e))
    })?;
    Ok(RPCResponse::create_by_req(RPCResult::Success(value), req))
}

fn projection_query_name_state(
    tx: &mut dyn BnsRegistryStoreTx,
    name: &str,
    now: u64,
) -> BnsRegistryResult<Option<NameState>> {
    let name = canonical_bns_name(name)?;
    tx.get_name(&name)?
        .map(|state| projection_materialize_name_state(tx, state, now))
        .transpose()
}

fn projection_resolve_owner(
    tx: &mut dyn BnsRegistryStoreTx,
    name: &str,
    now: u64,
) -> BnsRegistryResult<OwnerResolution> {
    let name = canonical_bns_name(name)?;
    let mut state = tx
        .get_name(&name)?
        .ok_or_else(|| BnsRegistryError::NameNotFound { name: name.clone() })?;
    state.materialize_status_at(now);
    if state.status != NameStatus::Active {
        return Err(BnsRegistryError::NameNotFound { name });
    }
    projection_resolve_owner_from_state(tx, &state, now)
}

fn projection_resolve_document(
    tx: &mut dyn BnsRegistryStoreTx,
    name: &str,
    doc_type: &str,
    now: u64,
) -> BnsRegistryResult<ResolveResult> {
    let name = canonical_bns_name(name)?;
    let doc_type = canonical_doc_type(doc_type)?;
    let raw_name_state = tx
        .get_name(&name)?
        .ok_or_else(|| BnsRegistryError::NameNotFound { name: name.clone() })?;
    let name_state = projection_materialize_name_state(tx, raw_name_state, now)?;
    let document_state = tx.get_current_document(&name, &doc_type)?.ok_or_else(|| {
        BnsRegistryError::DocumentNotFound {
            name: name.clone(),
            doc_type: doc_type.clone(),
        }
    })?;
    let owner = projection_resolve_owner_from_state(tx, &name_state, now)?;
    if matches!(document_state.effective_status_at(name_state.status, now),
        DocumentStatus::Active | DocumentStatus::Expired) {
        ensure_document_consistent(&name, &doc_type, &document_state, &owner.effective_owner)?;
    }
    let alias = tx.get_alias(&name)?;
    let proof_root = projection_current_proof_root(tx)?;
    let effective_controller = if document_state.controller.is_unset() {
        owner.effective_owner.clone()
    } else {
        document_state.controller.clone()
    };

    let mut result = ResolveResult {
        status: document_state.status,
        alias_kind: alias.as_ref().map_or(AliasKind::None, |state| state.kind),
        alias_target_did: alias.map_or_else(String::new, |state| state.target_did),
        name_state,
        document_state,
        owner,
        effective_controller,
        proof_root,
    };
    result.materialize_status_at(now);
    Ok(result)
}

fn projection_materialize_name_state(
    tx: &mut dyn BnsRegistryStoreTx,
    mut state: NameState,
    now: u64,
) -> BnsRegistryResult<NameState> {
    state.materialize_status_at(now);
    let owner = projection_resolve_owner_from_state(tx, &state, now)?;
    state.effective_owner = owner.effective_owner;
    state.owner_source = owner.source;
    state.standard_transfer_enabled = state.transferable
        && state.status == NameStatus::Active
        && owner.source == OwnerSource::AssetOwnerFallback;
    Ok(state)
}

fn projection_resolve_owner_from_state(
    tx: &mut dyn BnsRegistryStoreTx,
    state: &NameState,
    now: u64,
) -> BnsRegistryResult<OwnerResolution> {
    if state.semantic_owner.kind == PrincipalKind::BnsName {
        let authority = projection_authority_set(tx, &state.semantic_owner.value)?;
        if state.status == NameStatus::Active {
            let owner_state = tx
                .get_name(&state.semantic_owner.value)?
                .ok_or(BnsRegistryError::NoConcreteSigner)?;
            if owner_state.effective_status_at(now) != NameStatus::Active
                || authority.active_key_count == 0
            {
                return Err(BnsRegistryError::NoConcreteSigner);
            }
        }
        return Ok(OwnerResolution {
            effective_owner: state.semantic_owner.clone(),
            source: OwnerSource::ExplicitSemanticOwner,
            authority_root: authority.authority_root,
            authority_seq: authority.authority_seq,
        });
    }

    if is_top_level_name(&state.name) {
        let authority = projection_authority_set(tx, &state.name)?;
        return Ok(OwnerResolution {
            effective_owner: Principal::chain_account(state.asset_owner.clone()),
            source: OwnerSource::AssetOwnerFallback,
            authority_root: authority.authority_root,
            authority_seq: authority.authority_seq,
        });
    }

    let parent = parent_name(&state.name).ok_or_else(|| {
        BnsRegistryError::InvalidMutation("second-level name has no parent".to_string())
    })?;
    let mut parent_state = tx
        .get_name(parent)?
        .ok_or_else(|| BnsRegistryError::NameNotFound {
            name: parent.to_string(),
        })?;
    parent_state.materialize_status_at(now);
    if state.status == NameStatus::Active && parent_state.status != NameStatus::Active {
        return Err(BnsRegistryError::NoConcreteSigner);
    }
    let mut owner = projection_resolve_owner_from_state(tx, &parent_state, now)?;
    owner.source = OwnerSource::ParentInherited;
    Ok(owner)
}

fn projection_authority_set(
    tx: &mut dyn BnsRegistryStoreTx,
    name: &str,
) -> BnsRegistryResult<AuthoritySetState> {
    Ok(tx
        .get_authority_set(name)?
        .unwrap_or_else(|| AuthoritySetState::empty(name)))
}

fn projection_current_proof_root(tx: &mut dyn BnsRegistryStoreTx) -> BnsRegistryResult<String> {
    Ok(tx
        .latest_event()?
        .map_or_else(|| ZERO_HASH.to_string(), |record| record.log_root))
}

#[cfg(test)]
mod tests;
