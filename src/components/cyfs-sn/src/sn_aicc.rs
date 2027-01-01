//! `provider.profile` 的分配数据：`SNServerConfig.aicc_config_path` 指向的 JSON 文件。
//!
//! 文件写了 `servers` 时，分配完全由文件决定（自搭环境）；没有写时文件只提供
//! 链接，分配由 `SnAuthDB::get_user_aicc` 查询。

use cyfs_gateway_api::SnProviderState;
use log::{info, warn};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use url::Url;

/// 一个用户当前的 AICC 分配。
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct UserAiccInfo {
    pub state: SnProviderState,
    /// AICC 的完整 kRPC 地址（含 `/kapi/aicc`），只在 `ready` 时有值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AiccConfig {
    #[serde(default)]
    pub(crate) recharge_url: Option<String>,
    #[serde(default)]
    pub(crate) manage_url: Option<String>,
    #[serde(default)]
    servers: Option<HashMap<String, String>>,
    #[serde(default)]
    default: Option<String>,
    #[serde(default)]
    users: HashMap<String, AiccUserConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AiccUserConfig {
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    state: Option<SnProviderState>,
}

impl AiccConfig {
    fn parse(content: &[u8]) -> Result<Self, String> {
        let config: Self = serde_json::from_slice(content).map_err(|error| error.to_string())?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        for (field, url) in [
            ("recharge_url", &self.recharge_url),
            ("manage_url", &self.manage_url),
        ] {
            if let Some(url) = url {
                require_https(url).map_err(|error| format!("{field}: {error}"))?;
            }
        }
        let Some(servers) = self.servers.as_ref() else {
            if self.default.is_some() || !self.users.is_empty() {
                return Err("`default` and `users` need `servers`".to_string());
            }
            return Ok(());
        };
        for (name, url) in servers {
            require_https(url).map_err(|error| format!("servers.{name}: {error}"))?;
        }
        let user_servers = self
            .users
            .iter()
            .filter_map(|(user, entry)| Some((format!("users.{user}"), entry.server.as_ref()?)));
        for (field, server) in self
            .default
            .iter()
            .map(|server| ("default".to_string(), server))
            .chain(user_servers)
        {
            if !servers.contains_key(server) {
                return Err(format!("{field}: unknown server `{server}`"));
            }
        }
        Ok(())
    }

    /// 文件里写明的分配；没有写 `servers` 时返回 None，由调用方查询 AuthDB。
    pub(crate) fn assignment(&self, username: &str) -> Option<UserAiccInfo> {
        let servers = self.servers.as_ref()?;
        let user = self.users.get(username);
        let base_url = user
            .and_then(|user| user.server.as_ref())
            .or(self.default.as_ref())
            .and_then(|server| servers.get(server));
        let state = user.and_then(|user| user.state).unwrap_or(SnProviderState::Ready);
        Some(match (state, base_url) {
            (SnProviderState::Ready, Some(base_url)) => UserAiccInfo {
                state,
                base_url: Some(base_url.clone()),
            },
            // 既没有单独指定、也没有 default：这个用户没有分配。
            (SnProviderState::Ready, None) => UserAiccInfo {
                state: SnProviderState::Ineligible,
                base_url: None,
            },
            (state, _) => UserAiccInfo {
                state,
                base_url: None,
            },
        })
    }
}

pub(crate) fn require_https(value: &str) -> Result<(), String> {
    let url = Url::parse(value).map_err(|error| format!("invalid url `{value}`: {error}"))?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err(format!("`{value}` is not an https url"));
    }
    Ok(())
}

#[derive(Default)]
struct AiccConfigFileState {
    content: Option<Vec<u8>>,
    last_valid: Option<Arc<AiccConfig>>,
    last_error: Option<String>,
}

/// 每次查询都重新读文件（查询频率低、文件小），所以改文件立即生效，不用重启 SN。
pub(crate) struct AiccConfigFile {
    path: Option<PathBuf>,
    state: Mutex<AiccConfigFileState>,
}

impl AiccConfigFile {
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        let file = Self {
            path,
            state: Mutex::new(AiccConfigFileState::default()),
        };
        // 启动时先读一次，配置写错能马上在日志里看到。
        let _ = file.current();
        file
    }

    /// `Ok(None)` 表示没有配置文件。文件无效时沿用上次有效的内容；从来没有
    /// 有效内容时返回错误。
    pub(crate) fn current(&self) -> Result<Option<Arc<AiccConfig>>, String> {
        let Some(path) = self.path.as_deref() else {
            return Ok(None);
        };
        let content = std::fs::read(path);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match content {
            Ok(content) if state.content.as_ref() == Some(&content) => {}
            Ok(content) => {
                match AiccConfig::parse(&content) {
                    Ok(config) => {
                        info!("SN AICC config loaded: path={}", path.display());
                        state.last_valid = Some(Arc::new(config));
                        state.last_error = None;
                    }
                    Err(error) => state.reject(path, error),
                }
                state.content = Some(content);
            }
            Err(error) => {
                state.content = None;
                state.reject(path, error.to_string());
            }
        }
        match state.last_valid.as_ref() {
            Some(config) => Ok(Some(config.clone())),
            None => Err(state
                .last_error
                .clone()
                .unwrap_or_else(|| "AICC config has not been loaded".to_string())),
        }
    }
}

impl AiccConfigFileState {
    fn reject(&mut self, path: &Path, error: String) {
        // 同一个错误只记一次，不随查询刷屏。
        if self.last_error.as_ref() != Some(&error) {
            warn!(
                "SN AICC config {} is invalid, {}: {}",
                path.display(),
                if self.last_valid.is_some() {
                    "keep using the last valid content"
                } else {
                    "no valid content is available"
                },
                error
            );
        }
        self.last_error = Some(error);
    }
}

#[cfg(test)]
#[path = "sn_aicc_tests.rs"]
mod tests;
