use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use std::collections::HashMap;
use std::sync::Mutex;

mod sn_client;

pub use sn_client::*;

pub const CONTROL_SERVER: &str = "http://127.0.0.1:13451";
pub const DEFAULT_TUNNEL_PROBE_TIMEOUT_MS: u64 = 3_000;

/// Sort policy applied to batch tunnel URL probe results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelUrlSortPolicy {
    None,
    ReachableFirst,
    RttAscending,
    CallerPriorityThenRtt,
}

impl Default for TunnelUrlSortPolicy {
    fn default() -> Self {
        TunnelUrlSortPolicy::None
    }
}

/// Caller-supplied control over a tunnel URL probe call.
#[derive(Debug, Clone)]
pub struct TunnelProbeOptions {
    pub force_probe: bool,
    pub max_age_ms: Option<u64>,
    pub timeout_ms: Option<u64>,
    pub sort: TunnelUrlSortPolicy,
    pub include_unsupported: bool,
    /// Optional caller priority per URL. Lower number = higher priority.
    /// Used by `CallerPriorityThenRtt`. Length should match the URL slice
    /// in batch queries; missing entries are treated as `u32::MAX`.
    pub caller_priorities: Option<Vec<u32>>,
}

impl Default for TunnelProbeOptions {
    fn default() -> Self {
        Self {
            force_probe: false,
            max_age_ms: None,
            timeout_ms: Some(DEFAULT_TUNNEL_PROBE_TIMEOUT_MS),
            sort: TunnelUrlSortPolicy::None,
            include_unsupported: true,
            caller_priorities: None,
        }
    }
}

impl TunnelProbeOptions {
    pub fn timeout_ms_or_default(&self) -> u64 {
        self.timeout_ms.unwrap_or(DEFAULT_TUNNEL_PROBE_TIMEOUT_MS)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum ControlErrorCode {
    #[default]
    Failed,
    RpcError,
    InvalidData,
    NoGateway,
    UnknownCmd,
    Expired,
    InvalidUserName,
    InvalidPassword,
    InvalidToken,
    CreateTokenFailed,
    NotSupportLogin,
    ReadFileFailed,
    RunJsFailed,
    InvalidConfigType,
    ConfigNotFound,
    InvalidParams,
    SerializeFailed,
    InvalidMethod,
}

#[derive(thiserror::Error)]
#[error("{}", self.display_line())]
pub struct ControlError {
    code: ControlErrorCode,
    msg: String,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    trace: buckyos_kit::ErrorTrace,
}

pub type ControlResult<T> = std::result::Result<T, ControlError>;

impl ControlError {
    #[track_caller]
    pub fn new(code: ControlErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            source: None,
            trace: buckyos_kit::ErrorTrace::capture(),
        }
    }

    #[track_caller]
    pub fn with_source(
        code: ControlErrorCode,
        msg: impl Into<String>,
        source: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self {
            code,
            msg: msg.into(),
            source: Some(source.into()),
            trace: buckyos_kit::ErrorTrace::capture(),
        }
    }

    pub fn code(&self) -> ControlErrorCode {
        self.code
    }

    pub fn msg(&self) -> &str {
        &self.msg
    }

    pub fn trace(&self) -> &buckyos_kit::ErrorTrace {
        &self.trace
    }

    fn source_ref(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }

    fn display_line(&self) -> buckyos_kit::ErrorLine<'_> {
        buckyos_kit::ErrorLine::new(&self.code, &self.msg, self.source_ref())
    }
}

impl std::fmt::Debug for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.trace
            .fmt_debug(f, &self.code, &self.msg, self.source_ref())
    }
}

/// `cmd_err!(code)` / `cmd_err!(code, fmt, args..)` / `cmd_err!(fmt, args..)`
#[macro_export]
macro_rules! cmd_err {
    ( $fmt:literal ) => {
        $crate::ControlError::new(::std::default::Default::default(), format!($fmt))
    };
    ( $fmt:literal, $($arg:tt)* ) => {
        $crate::ControlError::new(::std::default::Default::default(), format!($fmt, $($arg)*))
    };
    ( $code:path ) => {
        $crate::ControlError::new($code, ::std::string::String::new())
    };
    ( $code:path, $($arg:tt)* ) => {
        $crate::ControlError::new($code, format!($($arg)*))
    };
}

/// Closure for `map_err` that keeps the error as `source`. Same forms as `cmd_err!`.
#[macro_export]
macro_rules! into_cmd_err {
    ( $fmt:literal ) => {
        |e| $crate::ControlError::with_source(::std::default::Default::default(), format!($fmt), e)
    };
    ( $fmt:literal, $($arg:tt)* ) => {
        |e| $crate::ControlError::with_source(::std::default::Default::default(), format!($fmt, $($arg)*), e)
    };
    ( $code:path ) => {
        |e| $crate::ControlError::with_source($code, ::std::string::String::new(), e)
    };
    ( $code:path, $($arg:tt)* ) => {
        |e| $crate::ControlError::with_source($code, format!($($arg)*), e)
    };
}

#[derive(Deserialize, Serialize)]
pub struct LoginReq {
    pub user_name: String,
    pub password: String,
    pub timestamp: u64,
}

#[derive(Serialize, Deserialize)]
pub struct ExternalCmd {
    pub name: String,
    pub description: String,
}

#[async_trait::async_trait]
pub trait GatewayControlCmdHandler: Send + Sync + 'static {
    async fn handle(&self, method: &str, params: Value) -> ControlResult<Value>;
}

#[async_trait::async_trait]
pub trait CyfsTokenFactory: Send + Sync + 'static {
    async fn create(&self, use_name: &str, password: &str, timestamp: u64)
    -> ControlResult<String>;
}

#[async_trait::async_trait]
pub trait CyfsTokenVerifier: Send + Sync + 'static {
    async fn verify_and_renew(&self, token: &str) -> ControlResult<Option<String>>;
}

pub struct GatewayControlClient {
    url: String,
    token: Mutex<Option<String>>,
}

impl GatewayControlClient {
    pub fn new(url: impl Into<String>, token: Option<String>) -> Self {
        Self {
            url: url.into(),
            token: Mutex::new(token),
        }
    }

    fn build_krpc(&self) -> kRPC::kRPC {
        let token = self.token.lock().unwrap().clone();
        kRPC::kRPC::new(self.url.as_str(), token)
    }

    fn update_token(&self, token: Option<String>) {
        if let Some(token) = token {
            *self.token.lock().unwrap() = Some(token);
        }
    }

    async fn call(&self, method: &str, params: Value) -> ControlResult<Value> {
        let krpc = self.build_krpc();
        let result = krpc
            .call(method, params)
            .await
            .map_err(|e| cmd_err!(ControlErrorCode::RpcError, "{:?}", e))?;
        Ok(result)
    }

    pub async fn get_latest_token(&self) -> Option<String> {
        let _ = self.refresh().await;
        self.token.lock().unwrap().clone()
    }

    pub async fn refresh(&self) -> ControlResult<Option<String>> {
        let result = self.call("refresh_token", Value::Null).await?;
        let token = result.as_str().map(|s| s.to_string());
        self.update_token(token.clone());
        Ok(token)
    }

    pub async fn login(&self, user_name: &str, password: &str) -> ControlResult<String> {
        let mut sha256 = sha2::Sha256::new();
        let timestamp = Utc::now().timestamp() as u64;
        sha256.update(format!("{}_{}_{}", user_name, password, timestamp));
        let password = hex::encode(sha256.finalize()).to_lowercase();
        let req = LoginReq {
            user_name: user_name.to_string(),
            password,
            timestamp,
        };
        let result = self
            .call("login", serde_json::to_value(&req).unwrap())
            .await?;
        let token = result
            .as_str()
            .ok_or_else(|| cmd_err!(ControlErrorCode::Failed))?
            .to_string();
        self.update_token(Some(token.clone()));
        Ok(token)
    }

    pub async fn get_config_by_id(&self, id: Option<&str>) -> ControlResult<Value> {
        let params = if let Some(id) = id {
            let mut params = HashMap::new();
            params.insert("id", id);
            serde_json::to_value(&params).unwrap()
        } else {
            Value::Null
        };
        self.call("get_config", params).await
    }

    pub async fn get_init_config(&self) -> ControlResult<Value> {
        self.call("get_init_config", Value::Null).await
    }

    pub async fn get_system_info(&self) -> ControlResult<Value> {
        self.call("get_system_info", Value::Null).await
    }

    /// Authenticated, runtime-scoped function metrics for the active configuration.
    pub async fn get_function_metrics(&self) -> ControlResult<Value> {
        self.call("get_function_metrics", Value::Null).await
    }

    pub async fn remove_rule(&self, id: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        self.call("remove_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn add_rule(&self, id: &str, rule: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        params.insert("rule", rule);
        self.call("add_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn append_rule(&self, id: &str, rule: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        params.insert("rule", rule);
        self.call("append_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn insert_rule(&self, id: &str, pos: i32, rule: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        params.insert("rule", rule);
        let pos = format!("{}", pos);
        params.insert("pos", pos.as_str());
        self.call("insert_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn move_rule(&self, id: &str, new_pos: i32) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        let pos = format!("{}", new_pos);
        params.insert("new_pos", pos.as_str());
        self.call("move_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn set_rule(&self, id: &str, rule: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("id", id);
        params.insert("rule", rule);
        self.call("set_rule", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn add_dispatch(
        &self,
        local: &str,
        target: &str,
        protocol: Option<&str>,
    ) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("local", local);
        params.insert("target", target);
        if let Some(protocol) = protocol {
            params.insert("protocol", protocol);
        }
        self.call("add_dispatch", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn remove_dispatch(
        &self,
        local: &str,
        protocol: Option<&str>,
    ) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("local", local);
        if let Some(protocol) = protocol {
            params.insert("protocol", protocol);
        }
        self.call("remove_dispatch", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn add_router(
        &self,
        server_id: Option<&str>,
        uri: &str,
        target: &str,
    ) -> ControlResult<Value> {
        let mut params = HashMap::new();
        if let Some(id) = server_id {
            params.insert("id", id);
        }
        params.insert("uri", uri);
        params.insert("target", target);
        self.call("add_router", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn remove_router(
        &self,
        server_id: Option<&str>,
        uri: &str,
        target: &str,
    ) -> ControlResult<Value> {
        let mut params = HashMap::new();
        if let Some(id) = server_id {
            params.insert("id", id);
        }
        params.insert("uri", uri);
        params.insert("target", target);
        self.call("remove_router", serde_json::to_value(&params).unwrap())
            .await
    }

    pub async fn get_connections(&self) -> ControlResult<Value> {
        self.call("get_connections", Value::Null).await
    }

    pub async fn get_connection_devices(&self) -> ControlResult<Value> {
        let result = self
            .call("get_connection_devices", Value::Null)
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn query_tunnel_url_statuses(
        &self,
        urls: &[String],
        options: TunnelProbeOptions,
    ) -> ControlResult<Value> {
        let sort = match options.sort {
            TunnelUrlSortPolicy::None => "none",
            TunnelUrlSortPolicy::ReachableFirst => "reachable_first",
            TunnelUrlSortPolicy::RttAscending => "rtt_ascending",
            TunnelUrlSortPolicy::CallerPriorityThenRtt => "caller_priority_then_rtt",
        };
        let params = json!({
            "urls": urls,
            "force_probe": options.force_probe,
            "max_age_ms": options.max_age_ms,
            "timeout_ms": options.timeout_ms,
            "sort": sort,
            "include_unsupported": options.include_unsupported,
            "caller_priorities": options.caller_priorities,
        });
        self.call("query_tunnel_url_statuses", params).await
    }

    pub async fn add_name_provider(
        &self,
        url: &str,
        trust_level: Option<i32>,
    ) -> ControlResult<Value> {
        let mut params = json!({
            "url": url,
        });
        if let Some(trust_level) = trust_level {
            params["trust_level"] = json!(trust_level);
        }
        self.call("add_name_provider", params).await
    }

    pub async fn collection_list(&self) -> ControlResult<Value> {
        let result = self
            .call("collection_list", Value::Null)
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn collection_get(&self, name: &str, key: Option<&str>) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("name", name);
        if let Some(key) = key {
            params.insert("key", key);
        }
        let result = self
            .call("collection_get", serde_json::to_value(&params).unwrap())
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn collection_set_add(&self, name: &str, value: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("name", name);
        params.insert("value", value);
        let result = self
            .call("collection_set_add", serde_json::to_value(&params).unwrap())
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn collection_set_del(&self, name: &str, value: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("name", name);
        params.insert("value", value);
        let result = self
            .call("collection_set_del", serde_json::to_value(&params).unwrap())
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn collection_map_put(
        &self,
        name: &str,
        key: &str,
        value: &str,
    ) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("name", name);
        params.insert("key", key);
        params.insert("value", value);
        let result = self
            .call("collection_map_put", serde_json::to_value(&params).unwrap())
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn collection_map_del(&self, name: &str, key: &str) -> ControlResult<Value> {
        let mut params = HashMap::new();
        params.insert("name", name);
        params.insert("key", key);
        let result = self
            .call("collection_map_del", serde_json::to_value(&params).unwrap())
            .await
            .map_err(into_cmd_err!(ControlErrorCode::RpcError))?;
        Ok(result)
    }

    pub async fn reload(&self) -> ControlResult<Value> {
        self.call("reload", Value::Null).await
    }

    pub async fn save_config(&self, config: Option<&str>) -> ControlResult<Value> {
        let params = if let Some(config) = config {
            let mut params = HashMap::new();
            params.insert("config", config);
            serde_json::to_value(&params).unwrap()
        } else {
            Value::Null
        };
        self.call("save_config", params).await
    }

    pub async fn get_external_cmds(&self) -> ControlResult<Vec<ExternalCmd>> {
        let result = self.call("external_cmds", Value::Null).await?;
        Ok(serde_json::from_value(result).map_err(into_cmd_err!(ControlErrorCode::InvalidData))?)
    }

    pub async fn get_external_cmd_help(&self, cmd: &str) -> ControlResult<String> {
        let mut params = HashMap::new();
        params.insert("cmd", cmd);
        let result = self
            .call("cmd_help", serde_json::to_value(&params).unwrap())
            .await?;
        Ok(serde_json::from_value(result).map_err(into_cmd_err!(ControlErrorCode::InvalidData))?)
    }

    pub async fn start_template(
        &self,
        template_id: &str,
        args: Vec<String>,
    ) -> ControlResult<Value> {
        let params = json!({
            "template_id": template_id,
            "args": args,
        });
        self.call("start", params).await
    }
}
