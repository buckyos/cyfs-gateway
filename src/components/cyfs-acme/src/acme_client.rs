//! acme_client.rs
//! ACME 客户端实现
use crate::eab::EabRegistration;
use anyhow::Result;
use base64::Engine;
use openssl::{
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509NameBuilder, X509ReqBuilder, extension::SubjectAlternativeName},
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
use reqwest;
use rustls::crypto::ring::sign::any_ecdsa_type;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Display;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::{sync::RwLock, time::Duration};
use tokio::fs;

const FINALIZE_POLL_ATTEMPTS: usize = 30;
const FINALIZE_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Trims, drops empty entries and removes duplicates (DNS names are case-insensitive).
fn unique_domains(domains: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    domains
        .iter()
        .map(|domain| domain.trim().trim_end_matches('.').to_string())
        .filter(|domain| !domain.is_empty())
        .filter(|domain| seen.insert(domain.to_ascii_lowercase()))
        .collect()
}

/// ACME 目录结构
#[derive(Debug, Deserialize, Clone)]
struct Directory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
    #[serde(rename = "revokeCert")]
    revoke_cert: String,
}

/// Nonce 管理器
#[derive(Debug)]
struct NonceManager {
    current_nonce: Mutex<Option<String>>,
}

impl NonceManager {
    fn new() -> Self {
        Self {
            current_nonce: Mutex::new(None),
        }
    }

    /// 获取 nonce,获取后当前 nonce 失效
    fn take_nonce(&self) -> Option<String> {
        let mut nonce = self.current_nonce.lock().unwrap();
        nonce.take()
    }

    /// 更新 nonce
    fn update_nonce(&self, new_nonce: String) {
        let mut nonce = self.current_nonce.lock().unwrap();
        *nonce = Some(new_nonce);
    }
}

struct AccountInner {
    email: String,
    key: PKey<Private>,
    kid: RwLock<Option<String>>,
}

/// ACME 账户信息
#[derive(Serialize, Deserialize)]
#[serde(into = "AccountConfig")]
#[serde(try_from = "AccountConfig")]
pub struct AcmeAccount {
    inner: Arc<AccountInner>,
}

impl Clone for AcmeAccount {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Into<AccountConfig> for AcmeAccount {
    fn into(self) -> AccountConfig {
        let key_pem = self
            .inner
            .key
            .private_key_to_pem_pkcs8()
            .expect("Failed to encode private key to PEM");
        let key_str = String::from_utf8(key_pem).expect("Failed to convert PEM to string");

        AccountConfig {
            email: self.inner.email.clone(),
            key: key_str,
            kid: self.inner.kid.read().unwrap().clone(),
        }
    }
}

impl TryFrom<AccountConfig> for AcmeAccount {
    type Error = openssl::error::ErrorStack;

    fn try_from(inner: AccountConfig) -> Result<Self, Self::Error> {
        let key = PKey::private_key_from_pem(inner.key.as_bytes())?;
        Ok(Self {
            inner: Arc::new(AccountInner {
                email: inner.email,
                key,
                kid: RwLock::new(inner.kid),
            }),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct AccountConfig {
    email: String,
    key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

impl std::fmt::Display for AcmeAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AcmeAccount(email: {})", self.inner.email)
    }
}

impl AcmeAccount {
    pub fn new(email: String) -> Self {
        info!("generate acme account key for {}", email);
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();

        Self {
            inner: Arc::new(AccountInner {
                email,
                key,
                kid: RwLock::new(None),
            }),
        }
    }

    pub async fn from_file(path: &Path) -> Result<Self> {
        info!("load acme account key from {}", path.display());
        let content = fs::read_to_string(path).await.map_err(|e| {
            error!(
                "read acme account key file {} failed, {}",
                path.display(),
                e
            );
            anyhow::anyhow!(
                "read acme account key file {} failed, {}",
                path.display(),
                e
            )
        })?;

        let account = serde_json::from_str(&content).map_err(|e| {
            error!(
                "parse acme account key file {} failed, {}",
                path.display(),
                e
            );
            anyhow::anyhow!(
                "parse acme account key file {} failed, {}",
                path.display(),
                e
            )
        })?;

        info!(
            "load acme account key from {} success, account: {}",
            path.display(),
            account
        );
        Ok(account)
    }

    pub async fn save_to_file(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json).await.map_err(|e| {
            error!("save acme account key to {} failed, {}", path.display(), e);
            anyhow::anyhow!("save acme account key to {} failed, {}", path.display(), e)
        })?;

        info!(
            "save acme account key to {} success, account: {}",
            path.display(),
            self
        );
        Ok(())
    }

    pub fn email(&self) -> &str {
        &self.inner.email
    }

    pub fn key(&self) -> &PKey<Private> {
        &self.inner.key
    }

    pub fn kid(&self) -> Option<String> {
        self.inner.kid.read().unwrap().clone()
    }

    pub fn set_kid(&self, kid: String) {
        let mut kid_lock = self.inner.kid.write().unwrap();
        *kid_lock = Some(kid);
    }
}

#[derive(Debug, Deserialize)]
struct AcmeError {
    #[serde(rename = "type", default = "default_acme_problem_type")]
    type_: String,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    status: Option<u16>,
}

#[derive(Debug)]
pub(crate) struct AcmeHttpError {
    status: reqwest::StatusCode,
    body: String,
    pub(crate) retry_after: Option<Duration>,
}

impl AcmeHttpError {
    #[cfg(test)]
    pub(crate) fn of(status: reqwest::StatusCode) -> Self {
        Self {
            status,
            body: String::new(),
            retry_after: None,
        }
    }

    /// The server does not want this order, as opposed to not now or not working.
    pub(crate) fn is_refusal(&self) -> bool {
        self.status.is_client_error() && self.status != reqwest::StatusCode::TOO_MANY_REQUESTS
    }
}

impl Display for AcmeHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP error: {} - {}", self.status, self.body)
    }
}

impl std::error::Error for AcmeHttpError {}

fn parse_retry_after(value: &str, now: chrono::DateTime<chrono::Utc>) -> Option<Duration> {
    let value = value.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let retry_at = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    Some(
        (retry_at.with_timezone(&chrono::Utc) - now)
            .to_std()
            .unwrap_or_default(),
    )
}

fn default_acme_problem_type() -> String {
    "about:blank".to_string()
}

#[derive(Debug, Deserialize)]
struct AcmeResponse<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<T>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    errors: Vec<AcmeError>,
}

/// ACME 客户端结构
#[derive(Clone)]
pub struct AcmeClient {
    inner: Arc<AcmeClientInner>,
}

struct AcmeClientInner {
    registration: Option<EabRegistration>,
    directory: tokio::sync::Mutex<Option<Directory>>,
    http_client: reqwest::Client,
    nonce_manager: NonceManager,
    account: AcmeAccount,
    acme_server: String,
}

/// 挑战响应接口
#[async_trait::async_trait]
pub trait AcmeChallengeResponder: Send + Sync {
    async fn respond_challenge<'a>(&self, challenges: &'a [Challenge]) -> Result<&'a Challenge>;
    /// Returns once the CA can be asked to check the challenge.
    async fn wait_propagation(&self, _challenge: &Challenge) -> Result<()> {
        Ok(())
    }
    fn revert_challenge(&self, challenge: &Challenge);
}

pub type AcmeChallengeResponderRef = Arc<dyn AcmeChallengeResponder>;

/// 证书订单会话
pub struct AcmeOrderSession {
    domains: Vec<String>,
    valid_days: u32,
    key_type: KeyType,
    status: OrderStatus,
    client: AcmeClient,
    responder: AcmeChallengeResponderRef,
    respond_logs: Vec<Challenge>,
    order_info: Option<OrderInfo>,
}

impl std::fmt::Display for AcmeOrderSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AcmeOrderSession(domains: {})", self.domains.join(","))
    }
}

impl AcmeOrderSession {
    /// The first non-wildcard domain becomes the CSR common name; every entry goes
    /// into the SAN extension and the single order.
    pub fn new(
        domains: Vec<String>,
        client: AcmeClient,
        responder: AcmeChallengeResponderRef,
    ) -> Self {
        Self {
            domains,
            valid_days: 90,
            key_type: KeyType::Rsa2048,
            status: OrderStatus::New,
            client,
            responder,
            respond_logs: vec![],
            order_info: None,
        }
    }

    /// 开始证书申请流程
    pub async fn start(&mut self) -> Result<(Vec<u8>, Vec<u8>)> {
        let directory = self.client.get_directory().await?;
        // 1. 创建订单
        let (authorizations, finalize_url, order_url) = self
            .client
            .create_order(&self.domains, directory.clone())
            .await?;

        // 更新订单信息和状态
        self.order_info = Some(OrderInfo {
            authorizations,
            finalize_url,
            order_url,
        });
        self.update_status(OrderStatus::Pending);

        // 2. 处理每个授权
        if let Some(order_info) = &self.order_info {
            // Publish the complete TXT set before the CA can cache a partial answer
            // for an apex and its wildcard. Record each success immediately for Drop.
            let first = self.respond_logs.len();
            for auth_url in &order_info.authorizations {
                // The responder uses the authorization name to find the group member.
                let challenges = self
                    .client
                    .get_challenge(auth_url, directory.clone())
                    .await?;
                info!(
                    "got acme challenge, client: {}, challenge: {:?}",
                    self, challenges
                );
                // 准备挑战响应
                let resp_challenge = self.responder.respond_challenge(&challenges).await?;
                self.respond_logs.push(resp_challenge.clone());
            }

            // Check every value, overlapping provider delays without spawning detached tasks.
            let prepared = &self.respond_logs[first..];
            futures_util::future::try_join_all(
                prepared
                    .iter()
                    .map(|challenge| self.responder.wait_propagation(challenge)),
            )
            .await?;

            for (auth_url, resp_challenge) in order_info.authorizations.iter().zip(prepared) {
                // 通知服务器验证挑战
                self.client
                    .verify_challenge(&resp_challenge.url, directory.clone())
                    .await?;

                // 等待验证完成
                self.client
                    .poll_authorization(auth_url, directory.clone())
                    .await?;
            }
        }

        // 3. 完成订单
        if let Some(order_info) = &self.order_info {
            // 生成CSR
            let (csr, private_key) = self.client.generate_csr(&self.domains)?;

            // Finalize订单
            let cert_url = self
                .client
                .finalize_order(
                    &order_info.finalize_url,
                    order_info.order_url.as_deref(),
                    directory.clone(),
                    &csr,
                )
                .await?;

            // 下载证书
            let cert = self
                .client
                .download_certificate(&cert_url, directory.clone())
                .await?;

            Ok((cert, private_key))
        } else {
            Err(anyhow::anyhow!("No order information available"))
        }
    }
}

impl Drop for AcmeOrderSession {
    fn drop(&mut self) {
        for log in self.respond_logs.iter() {
            self.responder.revert_challenge(log);
        }
    }
}

#[derive(Debug)]
struct OrderInfo {
    authorizations: Vec<String>,
    finalize_url: String,
    order_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OrderRequest {
    identifiers: Vec<Identifier>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Identifier {
    #[serde(rename = "type")]
    type_: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct OrderResponse {
    status: String,
    expires: String,
    identifiers: Vec<Identifier>,
    authorizations: Vec<String>,
    finalize: String,
}

impl AcmeOrderSession {
    // 更新状态的方法
    fn update_status(&mut self, new_status: OrderStatus) {
        self.status = new_status;
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Copy, Serialize, Deserialize)]
pub enum ChallengeType {
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(other)]
    Unknown,
}

impl Display for ChallengeType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            ChallengeType::Http01 => "http-01".to_string(),
            ChallengeType::Dns01 => "dns-01".to_string(),
            ChallengeType::TlsAlpn01 => "tls-alpn-01".to_string(),
            ChallengeType::Unknown => "unknown".to_string(),
        };
        write!(f, "{}", str)
    }
}

impl From<String> for ChallengeType {
    fn from(value: String) -> Self {
        match value.as_str() {
            "http-01" => ChallengeType::Http01,
            "dns-01" => ChallengeType::Dns01,
            "tls-alpn-01" => ChallengeType::TlsAlpn01,
            _ => ChallengeType::Unknown,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Challenge {
    pub domain: String,
    pub url: String,
    pub data: ChallengeData,
}

#[derive(Debug, Clone)]
pub enum ChallengeData {
    TlsAlpn01 { cert: Arc<CertifiedKey> },
    Http01 { token: String, key_auth: String },
    Dns01 { token: String, key_hash: String },
}

impl std::fmt::Display for AcmeClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AcmeClient(account: {})", self.inner.account)
    }
}

impl AcmeClient {
    // 已有方法改为使用 inner
    pub async fn new(account: AcmeAccount, acme_directory: String) -> Result<Self> {
        Self::with_registration(account, acme_directory, None)
    }

    pub(crate) fn with_registration(
        account: AcmeAccount,
        acme_directory: String,
        registration: Option<EabRegistration>,
    ) -> Result<Self> {
        info!("create acme client, account: {}", account);
        // RFC 8555 6.1 requires a User-Agent.
        let http_client = reqwest::Client::builder()
            .https_only(registration.is_some() && !cfg!(test))
            .user_agent(concat!("cyfs-acme/", env!("CARGO_PKG_VERSION")))
            .build()?;

        let inner = AcmeClientInner {
            registration,
            directory: tokio::sync::Mutex::new(None),
            http_client,
            nonce_manager: NonceManager::new(),
            account,
            acme_server: acme_directory,
        };

        let client = Self {
            inner: Arc::new(inner),
        };

        Ok(client)
    }

    pub fn account(&self) -> &AcmeAccount {
        &self.inner.account
    }

    async fn get_directory(&self) -> Result<Directory> {
        let mut directory = self.inner.directory.lock().await;
        if directory.is_some() {
            Ok(directory.clone().unwrap())
        } else {
            info!("get acme directory");
            // 从 ACME 服务器获取目录
            let dir: Directory = self
                .inner
                .http_client
                // .get("https://acme-v02.api.letsencrypt.org/directory")
                .get(self.inner.acme_server.as_str())
                .send()
                .await
                .map_err(|e| {
                    error!("get acme directory failed, {}", e);
                    anyhow::Error::new(e).context("get acme directory failed")
                })?
                .json()
                .await
                .map_err(|e| {
                    error!("parse acme directory failed, {}", e);
                    anyhow::Error::new(e).context("parse acme directory failed")
                })?;

            info!("get acme directory success, directory: {:?}", dir);
            if self.account().kid().is_none() {
                self.register_account(dir.clone()).await?;
            }
            *directory = Some(dir.clone());
            Ok(dir)
        }
    }
    async fn register_account(&self, directory: Directory) -> Result<()> {
        info!("register acme account, client: {}", self);
        let mut payload = serde_json::json!({ "termsOfServiceAgreed": true });
        if self.inner.registration.is_none() || !self.account().email().is_empty() {
            payload["contact"] = serde_json::json!([format!("mailto:{}", self.account().email())]);
        }
        let mut existing = None;
        if let Some(eab) = &self.inner.registration {
            if eab.should_lookup() {
                let lookup = serde_json::json!({ "onlyReturnExisting": true });
                existing = self.post_account(&directory, &lookup).await?;
            }
            if existing.is_none() {
                payload["externalAccountBinding"] = eab
                    .binding(&directory.new_account, &self.account_jwk()?)
                    .await?;
            }
        }
        let kid = match existing {
            Some(kid) => kid,
            None => self
                .post_account(&directory, &payload)
                .await?
                .ok_or_else(|| anyhow::anyhow!("ACME account not found"))?,
        };
        if let Some(eab) = &self.inner.registration {
            eab.store(self.account(), &kid)?;
        }
        self.inner.account.set_kid(kid);
        Ok(())
    }

    async fn post_account(
        &self,
        directory: &Directory,
        payload: &serde_json::Value,
    ) -> Result<Option<String>> {
        let nonce = self.get_nonce(directory.clone()).await?;
        let jws = self.sign_request_new_account(&directory.new_account, &nonce, payload)?;

        let response = self
            .inner
            .http_client
            .post(&directory.new_account)
            .header("Content-Type", "application/jose+json")
            .json(&jws)
            .send()
            .await
            .map_err(|e| {
                error!("register acme account failed, client: {}, {}", self, e);
                anyhow::Error::new(e)
                    .context(format!("register acme account failed, client: {self}"))
            })?;

        if !response.status().is_success() {
            let err = Self::response_error(response).await;
            if payload.get("onlyReturnExisting").is_some()
                && let Some(http) = err.downcast_ref::<AcmeHttpError>()
                && http.status == reqwest::StatusCode::BAD_REQUEST
                && let Ok(problem) = serde_json::from_str::<AcmeError>(&http.body)
                && problem.type_ == "urn:ietf:params:acme:error:accountDoesNotExist"
            {
                return Ok(None);
            }
            return Err(err);
        }
        let kid = response
            .headers()
            .get("Location")
            .ok_or_else(|| anyhow::anyhow!("No Location header in new account response"))?
            .to_str()?
            .to_string();
        let account: AccountResponse = self.handle_response(response).await?;
        if self.inner.registration.is_some() && (account.status != "valid" || kid.is_empty()) {
            anyhow::bail!("ACME account is not valid");
        }
        Ok(Some(kid))
    }

    fn account_jwk(&self) -> Result<serde_json::Value> {
        let rsa = self.account().key().rsa()?;
        Ok(serde_json::json!({
            "kty": "RSA",
            "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),
            "e": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(rsa.e().to_vec()),
        }))
    }

    /// 专门用于账户注册的签名请求
    fn sign_request_new_account<T: Serialize>(
        &self,
        url: &str,
        nonce: &str,
        payload: &T,
    ) -> Result<serde_json::Value> {
        let payload_str = serde_json::to_string(payload)?;
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_str);

        let protected = serde_json::json!({
            "alg": "RS256",
            "nonce": nonce,
            "url": url,
            "jwk": self.account_jwk()?
        });

        let protected_str = serde_json::to_string(&protected)?;
        let protected_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(protected_str);

        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let mut signer = openssl::sign::Signer::new(
            openssl::hash::MessageDigest::sha256(),
            &self.account().key(),
        )?;
        let mut signature = vec![0; signer.len()?];
        signer.sign_oneshot(&mut signature, signing_input.as_bytes())?;

        let signature_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);

        Ok(serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
    }

    // 新增方法
    async fn get_challenge(&self, auth_url: &str, directory: Directory) -> Result<Vec<Challenge>> {
        info!(
            "get acme challenge, client: {}, auth_url: {}",
            self, auth_url
        );

        let authz: AuthzResponse =
            self.signed_post_as_get(auth_url, directory)
                .await
                .map_err(|e| {
                    error!(
                        "get acme challenge failed, client: {}, auth_url: {}, {}",
                        self, auth_url, e
                    );
                    e.context(format!(
                        "get acme challenge failed, client: {}, auth_url: {}",
                        self, auth_url
                    ))
                })?;

        let domain = if authz.wildcard {
            format!("*.{}", authz.identifier.value)
        } else {
            authz.identifier.value.clone()
        };
        let mut challengs = vec![];
        for challenge in authz.challenges.iter() {
            match challenge.type_ {
                ChallengeType::Http01 => {
                    challengs.push(Challenge {
                        domain: domain.clone(),
                        url: challenge.url.clone(),
                        data: ChallengeData::Http01 {
                            token: challenge.token.clone(),
                            key_auth: self.compute_key_authorization(&challenge.token)?,
                        },
                    });
                }
                ChallengeType::Dns01 => {
                    challengs.push(Challenge {
                        domain: domain.clone(),
                        url: challenge.url.clone(),
                        data: ChallengeData::Dns01 {
                            token: challenge.token.clone(),
                            key_hash: self.compute_key_authorization_hash(&challenge.token)?,
                        },
                    });
                }
                ChallengeType::TlsAlpn01 => {
                    challengs.push(Challenge {
                        domain: domain.clone(),
                        url: challenge.url.clone(),
                        data: ChallengeData::TlsAlpn01 {
                            cert: Arc::new(self.compute_tls_alpn_01_key(
                                authz.identifier.value.as_str(),
                                &challenge.token,
                            )?),
                        },
                    });
                }
                _ => {}
            }
        }

        Ok(challengs)
    }

    fn compute_key_authorization(&self, token: &str) -> Result<String> {
        // 计算 key authorization: token + "." + base64url(JWK thumbprint)
        let jwk = serde_json::json!({
            "kty": "RSA",
            "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.n().to_vec()),
            "e": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.e().to_vec()),
        });

        let jwk_str = serde_json::to_string(&jwk)?;
        let mut hasher = openssl::sha::Sha256::new();
        hasher.update(jwk_str.as_bytes());
        let thumbprint = hasher.finish();

        Ok(format!(
            "{}.{}",
            token,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(thumbprint)
        ))
    }

    fn compute_key_authorization_hash(&self, token: &str) -> Result<String> {
        let mut hasher = Sha256::new();
        hasher.update(self.compute_key_authorization(token)?.as_bytes());
        let key_bytes = hasher.finalize();
        Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_bytes))
    }

    fn compute_tls_alpn_01_key(&self, domain: &str, token: &str) -> Result<CertifiedKey> {
        let mut params = rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|e| {
            error!("generate tls alpn01 key failed, domain: {}, {}", domain, e);
            anyhow::anyhow!("generate tls alpn01 key failed, domain: {}, {}", domain, e)
        })?;
        let key_auth = self.compute_key_authorization_hash(token)?;
        params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(key_auth.as_str())
                .unwrap()
                .as_slice(),
        )];
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|e| {
            error!("generate tls alpn01 key failed, domain: {}, {}", domain, e);
            anyhow::anyhow!("generate tls alpn01 key failed, domain: {}, {}", domain, e)
        })?;
        let cert = params.self_signed(&key_pair).map_err(|e| {
            error!("generate tls alpn01 key failed, domain: {}, {}", domain, e);
            anyhow::anyhow!("generate tls alpn01 key failed, domain: {}, {}", domain, e)
        })?;

        let sk = any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key_pair.serialize_der(),
        )))
        .map_err(|e| {
            error!("generate tls alpn01 key failed, domain: {}, {}", domain, e);
            anyhow::anyhow!("generate tls alpn01 key failed, domain: {}, {}", domain, e)
        })?;
        let certi_key = CertifiedKey::new(vec![cert.der().clone()], sk);
        Ok(certi_key)
    }

    /// 处理ACME响应，不关心返回值
    async fn handle_response_no_body(&self, response: reqwest::Response) -> Result<()> {
        // 更新nonce
        if let Some(new_nonce) = response.headers().get("Replay-Nonce") {
            if let Ok(nonce) = new_nonce.to_str() {
                self.inner.nonce_manager.update_nonce(nonce.to_string());
            }
        }

        // 检查状态码
        let status = response.status();
        if !status.is_success() {
            return Err(Self::response_error(response).await);
        }

        Ok(())
    }

    async fn verify_challenge(&self, challenge_url: &str, directory: Directory) -> Result<()> {
        info!(
            "verify acme challenge, client: {}, challenge_url: {}",
            self, challenge_url
        );
        self.signed_post_no_body(challenge_url, directory, &serde_json::json!({}))
            .await
            .map_err(|e| {
                error!(
                    "verify acme challenge failed, client: {}, challenge_url: {}, {}",
                    self, challenge_url, e
                );
                e.context(format!(
                    "verify acme challenge failed, client: {}, challenge_url: {}",
                    self, challenge_url
                ))
            })
    }

    /// 轮询授权状态
    async fn poll_authorization(&self, auth_url: &str, directory: Directory) -> Result<()> {
        info!(
            "poll acme authorization, client: {}, auth_url: {}",
            self, auth_url
        );
        let max_attempts = 10;
        let wait_seconds = 3;

        for _ in 0..max_attempts {
            let authz: AuthzResponse = self
                .signed_post_as_get(auth_url, directory.clone())
                .await
                .map_err(|e| {
                error!(
                    "poll acme authorization failed, client: {}, auth_url: {}, {}",
                    self, auth_url, e
                );
                e.context(format!(
                    "poll acme authorization failed, client: {}, auth_url: {}",
                    self, auth_url
                ))
            })?;

            match authz.status.as_str() {
                "valid" => {
                    info!(
                        "poll acme authorization success, client: {}, auth_url: {}",
                        self, auth_url
                    );
                    return Ok(());
                }
                "pending" => {
                    info!(
                        "poll acme authorization pending, client: {}, auth_url: {}, wait {} seconds",
                        self, auth_url, wait_seconds
                    );
                    tokio::time::sleep(Duration::from_secs(wait_seconds)).await;
                    continue;
                }
                "invalid" => {
                    let challenge_errors = authz
                        .challenges
                        .iter()
                        .filter_map(|challenge| challenge.error.as_ref())
                        .map(|error| match error.detail.as_deref() {
                            Some(detail) if !detail.is_empty() => {
                                format!("{}: {}", error.type_, detail)
                            }
                            _ => error.type_.clone(),
                        })
                        .collect::<Vec<_>>();
                    let detail = if challenge_errors.is_empty() {
                        "no challenge error detail returned".to_string()
                    } else {
                        challenge_errors.join("; ")
                    };
                    error!(
                        "poll acme authorization failed, client: {}, auth_url: {}, status: {}, detail: {}",
                        self, auth_url, authz.status, detail
                    );
                    return Err(anyhow::anyhow!("Authorization failed: {}", detail));
                }
                _ => {
                    error!(
                        "poll acme authorization failed, client: {}, auth_url: {}, status: {}",
                        self, auth_url, authz.status
                    );
                    return Err(anyhow::anyhow!(
                        "Unexpected authorization status: {}",
                        authz.status
                    ));
                }
            }
        }

        info!(
            "poll acme authorization timeout, client: {}, auth_url: {}",
            self, auth_url
        );
        Err(anyhow::anyhow!("Authorization polling timeout"))
    }

    /// 完成订单
    async fn finalize_order(
        &self,
        url: &str,
        order_url: Option<&str>,
        directory: Directory,
        csr: &[u8],
    ) -> Result<String> {
        info!(
            "finalize acme order, client: {}, url: {}, csr: {}",
            self,
            url,
            csr.len()
        );
        let payload = serde_json::json!({
            "csr": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(csr)
        });

        let mut response: FinalizeResponse = self
            .signed_post(url, directory.clone(), &payload)
            .await
            .map_err(|e| {
                error!(
                    "finalize acme order failed, client: {}, url: {}, csr: {}, {}",
                    self,
                    url,
                    csr.len(),
                    e
                );
                e.context(format!(
                    "finalize acme order failed, client: {}, url: {}, csr: {}",
                    self,
                    url,
                    csr.len()
                ))
            })?;

        info!(
            "finalize acme order success, client: {}, url: {}, csr: {}, response: {:?}",
            self,
            url,
            csr.len(),
            response
        );
        // The CA may issue after it has answered (RFC 8555 7.4).
        for _ in 0..FINALIZE_POLL_ATTEMPTS {
            let (Some(order_url), "processing") = (order_url, response.status.as_str()) else {
                break;
            };
            tokio::time::sleep(FINALIZE_POLL_INTERVAL).await;
            response = self
                .signed_post_as_get(order_url, directory.clone())
                .await
                .map_err(|e| e.context("poll acme order failed"))?;
        }
        match response.status.as_str() {
            "valid" => Ok(response
                .certificate
                .ok_or_else(|| anyhow::anyhow!("No certificate URL in response"))?),
            _ => Err(anyhow::anyhow!(
                "Order finalization failed: {}",
                response.status
            )),
        }
    }

    /// 下载证书
    async fn download_certificate(&self, url: &str, directory: Directory) -> Result<Vec<u8>> {
        info!("download acme certificate, client: {}, url: {}", self, url);

        let cert_data = self
            .signed_post_as_get_bytes(url, directory, Some("application/pem-certificate-chain"))
            .await
            .map_err(|e| {
                error!(
                    "download acme certificate failed, client: {}, url: {}, {}",
                    self, url, e
                );
                e.context("download acme certificate failed")
            })?;

        info!(
            "download acme certificate success, client: {}, url: {}",
            self, url
        );
        Ok(cert_data)
    }

    /// 创建新的订单
    async fn create_order(
        &self,
        domains: &[String],
        directory: Directory,
    ) -> Result<(Vec<String>, String, Option<String>)> {
        let identifiers = unique_domains(domains);
        if identifiers.is_empty() {
            return Err(anyhow::anyhow!("acme order has no domains"));
        }
        info!(
            "create acme order, client: {}, domains: {}",
            self,
            identifiers.join(",")
        );
        // 构造订单请求
        let request = OrderRequest {
            identifiers: identifiers
                .iter()
                .map(|domain| Identifier {
                    type_: "dns".to_string(),
                    value: domain.clone(),
                })
                .collect(),
        };

        // 发送订单请求
        let (response, order_url): (OrderResponse, Option<String>) = self
            .signed_post_with_location(directory.new_order.clone().as_str(), directory, &request)
            .await
            .map_err(|e| {
                error!(
                    "create acme order failed, client: {}, domains: {}, {}",
                    self,
                    domains.join(","),
                    e
                );
                e.context(format!(
                    "create acme order failed, client: {}, domains: {}",
                    self,
                    domains.join(",")
                ))
            })?;

        info!(
            "create acme order success, client: {}, domains: {}, response: {:?}",
            self,
            domains.join(","),
            response
        );

        // 返回授权URL列表和finalize URL
        Ok((response.authorizations, response.finalize, order_url))
    }

    fn generate_csr(&self, domains: &[String]) -> Result<(Vec<u8>, Vec<u8>)> {
        let domains = unique_domains(domains);
        let primary = domains
            .iter()
            .find(|domain| !domain.starts_with("*."))
            .or_else(|| domains.first())
            .ok_or_else(|| anyhow::anyhow!("acme CSR has no domains"))?;

        let rsa = Rsa::generate(2048)?;
        let pkey = PKey::from_rsa(rsa)?;

        let mut builder = X509ReqBuilder::new()?;
        builder.set_pubkey(&pkey)?;

        let mut name_builder = X509NameBuilder::new()?;
        name_builder.append_entry_by_text("CN", primary)?;
        builder.set_subject_name(&name_builder.build())?;

        let mut san = SubjectAlternativeName::new();
        for domain in &domains {
            san.dns(domain);
        }
        let ext = san.build(&builder.x509v3_context(None))?;
        let mut stack = openssl::stack::Stack::new()?;
        stack.push(ext)?;
        builder.add_extensions(&stack)?;

        builder.sign(&pkey, openssl::hash::MessageDigest::sha256())?;

        Ok((builder.build().to_der()?, pkey.private_key_to_pem_pkcs8()?))
    }

    /// 发送签名的POST请求并处理响应
    async fn signed_post<T, R>(&self, url: &str, directory: Directory, payload: &T) -> Result<R>
    where
        T: Serialize,
        R: DeserializeOwned,
    {
        let (result, _) = self
            .signed_post_with_location(url, directory, payload)
            .await?;
        Ok(result)
    }

    async fn signed_post_with_location<T, R>(
        &self,
        url: &str,
        directory: Directory,
        payload: &T,
    ) -> Result<(R, Option<String>)>
    where
        T: Serialize,
        R: DeserializeOwned,
    {
        let nonce = self.get_nonce(directory).await?;
        let jws = self.sign_request(url, &nonce, payload)?;

        let response = self
            .inner
            .http_client
            .post(url)
            .header("Content-Type", "application/jose+json")
            .json(&jws)
            .send()
            .await?;
        let location = response
            .headers()
            .get("Location")
            .and_then(|location| location.to_str().ok())
            .map(str::to_string);

        Ok((self.handle_response(response).await?, location))
    }

    async fn signed_post_as_get<R>(&self, url: &str, directory: Directory) -> Result<R>
    where
        R: DeserializeOwned,
    {
        let nonce = self.get_nonce(directory).await?;
        let jws = self.sign_request_post_as_get(url, &nonce)?;

        let response = self
            .inner
            .http_client
            .post(url)
            .header("Content-Type", "application/jose+json")
            .json(&jws)
            .send()
            .await?;

        self.handle_response(response).await
    }

    async fn signed_post_as_get_bytes(
        &self,
        url: &str,
        directory: Directory,
        accept: Option<&str>,
    ) -> Result<Vec<u8>> {
        let nonce = self.get_nonce(directory).await?;
        let jws = self.sign_request_post_as_get(url, &nonce)?;

        let mut request = self
            .inner
            .http_client
            .post(url)
            .header("Content-Type", "application/jose+json");
        if let Some(accept) = accept {
            request = request.header("Accept", accept);
        }

        let response = request.json(&jws).send().await?;

        if let Some(new_nonce) = response.headers().get("Replay-Nonce") {
            if let Ok(nonce) = new_nonce.to_str() {
                self.inner.nonce_manager.update_nonce(nonce.to_string());
            }
        }

        let status = response.status();
        if !status.is_success() {
            return Err(Self::response_error(response).await);
        }

        Ok(response.bytes().await?.to_vec())
    }

    /// 获取 nonce
    async fn get_nonce(&self, directory: Directory) -> Result<String> {
        if let Some(nonce) = self.inner.nonce_manager.take_nonce() {
            Ok(nonce)
        } else {
            self.fetch_new_nonce(directory).await
        }
    }

    /// 从服务器获取新的 nonce
    async fn fetch_new_nonce(&self, directory: Directory) -> Result<String> {
        info!("fetch acme nonce, client: {}", self);
        let response = self
            .inner
            .http_client
            .head(&directory.new_nonce)
            .send()
            .await
            .map_err(|e| {
                error!("fetch acme nonce failed, client: {}, {}", self, e);
                anyhow::Error::new(e).context(format!("fetch acme nonce failed, client: {self}"))
            })?;

        let nonce = response
            .headers()
            .get("Replay-Nonce")
            .ok_or_else(|| anyhow::anyhow!("No nonce found"))?
            .to_str()?
            .to_string();

        info!(
            "fetch acme nonce success, client: {}, nonce: {}",
            self, nonce
        );

        Ok(nonce)
    }

    async fn response_error(response: reqwest::Response) -> anyhow::Error {
        let status = response.status();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| parse_retry_after(value, chrono::Utc::now()));
        let body = response.text().await.unwrap_or_else(|e| e.to_string());
        error!("acme response error, status: {}, body: {}", status, body);
        AcmeHttpError {
            status,
            body,
            retry_after,
        }
        .into()
    }

    /// 处理ACME响应
    async fn handle_response<R>(&self, response: reqwest::Response) -> Result<R>
    where
        R: DeserializeOwned,
    {
        // 更新nonce
        if let Some(new_nonce) = response.headers().get("Replay-Nonce") {
            if let Ok(nonce) = new_nonce.to_str() {
                self.inner.nonce_manager.update_nonce(nonce.to_string());
            }
        }

        // 检查状态码
        let status = response.status();
        if !status.is_success() {
            return Err(Self::response_error(response).await);
        }

        // 解析响应体
        let body = response.text().await?;
        let result = serde_json::from_str(&body).map_err(|e| {
            error!(
                "decode acme response failed, status: {}, error: {}, body: {}",
                status, e, body
            );
            anyhow::anyhow!("decode acme response failed: {}", e)
        })?;
        Ok(result)
    }

    /// 签名请求数据
    fn sign_request<T: Serialize>(
        &self,
        url: &str,
        nonce: &str,
        payload: &T,
    ) -> Result<serde_json::Value> {
        let payload_str = serde_json::to_string(payload)?;
        let payload_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload_str);

        let protected = if let Some(kid) = self.inner.account.kid() {
            // 已注册账户使用 kid
            serde_json::json!({
                "alg": "RS256",
                "kid": kid,
                "nonce": nonce,
                "url": url
            })
        } else {
            // 未注册账户使用 jwk
            serde_json::json!({
                "alg": "RS256",
                "nonce": nonce,
                "url": url,
                "jwk": {
                    "kty": "RSA",
                    "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.n().to_vec()),
                    "e": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.e().to_vec()),
                }
            })
        };

        let protected_str = serde_json::to_string(&protected)?;
        let protected_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(protected_str);

        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let mut signer = openssl::sign::Signer::new(
            openssl::hash::MessageDigest::sha256(),
            &self.account().key(),
        )?;
        let mut signature = vec![0; signer.len()?];
        signer.sign_oneshot(&mut signature, signing_input.as_bytes())?;

        let signature_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);

        Ok(serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
    }

    fn sign_request_post_as_get(&self, url: &str, nonce: &str) -> Result<serde_json::Value> {
        let payload_b64 = String::new();

        let protected = if let Some(kid) = self.inner.account.kid() {
            serde_json::json!({
                "alg": "RS256",
                "kid": kid,
                "nonce": nonce,
                "url": url
            })
        } else {
            serde_json::json!({
                "alg": "RS256",
                "nonce": nonce,
                "url": url,
                "jwk": {
                    "kty": "RSA",
                    "n": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.n().to_vec()),
                    "e": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.account().key().rsa()?.e().to_vec()),
                }
            })
        };

        let protected_str = serde_json::to_string(&protected)?;
        let protected_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(protected_str);

        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let mut signer = openssl::sign::Signer::new(
            openssl::hash::MessageDigest::sha256(),
            &self.account().key(),
        )?;
        let mut signature = vec![0; signer.len()?];
        signer.sign_oneshot(&mut signature, signing_input.as_bytes())?;

        let signature_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);

        Ok(serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
    }

    /// 发送签名的POST请求，不需要响应体
    async fn signed_post_no_body<T: Serialize>(
        &self,
        url: &str,
        directory: Directory,
        payload: &T,
    ) -> Result<()> {
        let nonce = self.get_nonce(directory).await?;
        let jws = self.sign_request(url, &nonce, payload)?;

        let response = self
            .inner
            .http_client
            .post(url)
            .header("Content-Type", "application/jose+json")
            .json(&jws)
            .send()
            .await?;

        self.handle_response_no_body(response).await
    }
}

#[derive(Debug)]
enum KeyType {
    Rsa2048,
    Rsa4096,
    // 可以后续添加 ECC 等其他类型
}

#[derive(Debug, PartialEq)]
enum OrderStatus {
    New,
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

#[derive(Debug, Deserialize)]
struct AuthzResponse {
    identifier: Identifier,
    #[serde(default)]
    wildcard: bool,
    status: String,
    expires: String,
    challenges: Vec<ChallengeResponse>,
}

#[derive(Debug, Deserialize)]
struct ChallengeResponse {
    #[serde(rename = "type")]
    type_: ChallengeType,
    url: String,
    status: String,
    // Challenge types we do not use (dns-persist-01) have none.
    #[serde(default)]
    token: String,
    #[serde(default)]
    error: Option<AcmeError>,
}

#[derive(Debug, Deserialize)]
struct FinalizeResponse {
    status: String,
    certificate: Option<String>,
    #[serde(default)]
    error: Option<AcmeError>,
}

#[derive(Debug, Deserialize)]
struct AccountResponse {
    status: String,
    #[serde(default)]
    contact: Vec<String>,
    orders: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_accepts_seconds_and_http_dates() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-09-11T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            parse_retry_after("3600", now),
            Some(Duration::from_secs(3600))
        );
        assert_eq!(
            parse_retry_after("Sat, 12 Sep 2026 00:00:00 GMT", now),
            Some(Duration::from_secs(86400))
        );
        assert_eq!(
            parse_retry_after("Thu, 10 Sep 2026 00:00:00 GMT", now),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("invalid", now), None);
    }

    #[tokio::test]
    async fn create_order_preserves_rate_limit_detail_and_retry_after() {
        let server = crate::test_acme::MockAcme::new().await;
        server
            .state
            .fail_orders
            .store(true, std::sync::atomic::Ordering::SeqCst);
        server.order_gate.add_permits(1);
        let client = AcmeClient::new(
            AcmeAccount::new("test@example.com".to_string()),
            format!("{}/directory", server.url),
        )
        .await
        .unwrap();
        let directory = client.get_directory().await.unwrap();
        let error = client
            .create_order(&["example.com".to_string()], directory)
            .await
            .unwrap_err();
        let http_error = error.downcast_ref::<AcmeHttpError>().unwrap();
        assert_eq!(http_error.status, reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(http_error.retry_after, Some(Duration::from_secs(3600)));
        assert!(format!("{error:#}").contains("test issuance limit"));
    }

    #[test]
    fn authz_response_parses_challenge_error() {
        let authz: AuthzResponse = serde_json::from_value(serde_json::json!({
            "identifier": {"type": "dns", "value": "example.com"},
            "status": "invalid",
            "expires": "2026-07-24T00:00:00Z",
            "challenges": [{
                "type": "dns-01",
                "url": "https://acme.example/challenge/1",
                "status": "invalid",
                "token": "challenge-token",
                "error": {
                    "type": "urn:ietf:params:acme:error:dns",
                    "detail": "TXT record was not found",
                    "status": 400
                }
            }]
        }))
        .unwrap();

        let error = authz.challenges[0].error.as_ref().unwrap();
        assert_eq!(error.type_, "urn:ietf:params:acme:error:dns");
        assert_eq!(error.detail.as_deref(), Some("TXT record was not found"));
        assert_eq!(error.status, Some(400));
    }

    #[test]
    fn authz_response_accepts_challenge_error_without_optional_problem_members() {
        let authz: AuthzResponse = serde_json::from_value(serde_json::json!({
            "identifier": {"type": "dns", "value": "example.com"},
            "status": "invalid",
            "expires": "2026-07-24T00:00:00Z",
            "challenges": [{
                "type": "dns-01",
                "url": "https://acme.example/challenge/1",
                "status": "invalid",
                "token": "challenge-token",
                "error": {}
            }]
        }))
        .unwrap();

        let error = authz.challenges[0].error.as_ref().unwrap();
        assert_eq!(error.type_, "about:blank");
        assert_eq!(error.detail, None);
        assert_eq!(error.status, None);
    }

    #[test]
    fn post_as_get_uses_empty_payload() {
        let client = AcmeClient {
            inner: Arc::new(AcmeClientInner {
                registration: None,
                directory: tokio::sync::Mutex::new(None),
                http_client: reqwest::Client::new(),
                nonce_manager: NonceManager::new(),
                account: AcmeAccount::new("test@example.com".to_string()),
                acme_server: "https://example.com/directory".to_string(),
            }),
        };

        let jws = client
            .sign_request_post_as_get("https://example.com/acme/authz/1", "nonce")
            .unwrap();

        assert_eq!(jws["payload"].as_str(), Some(""));
    }
}
