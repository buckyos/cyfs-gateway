use crate::acme_client::{
    AcmeAccount, AcmeChallengeResponderRef, AcmeClient, AcmeHttpError, AcmeOrderSession,
};
use crate::default_challenge_responder::DefaultChallengeResponder;
use crate::{Challenge, ChallengeData, ChallengeType};
use anyhow::Result;
use cyfs_identity_cert::{
    CertManager, InstalledCertificate, certificate_manager, certificate_summary,
    install_acme_certificate, installed_certificate, reissue_requested,
    validate_identity_certificate,
};
use log::*;
use name_client::{IdentityMaterial, IdentityRoots, IdentityUsage};
use openssl::pkey::PKey;
use openssl::x509::X509;
use rand::Rng;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use boa_engine::{JsString, JsValue};
use buckyos_js_runtime::{JsPkgManager, JsPkgManagerRef};
use std::collections::HashMap;
use std::fmt::{Debug, Formatter};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::fs;
use tokio::task;
use tokio::task::JoinHandle;

pub const ACME_TLS_ALPN_NAME: &[u8] = b"acme-tls/1";

pub fn is_tls_alpn_challenge(client_hello: &ClientHello) -> bool {
    client_hello
        .alpn()
        .into_iter()
        .flatten()
        .eq([ACME_TLS_ALPN_NAME])
}

#[derive(Clone)]
struct CertInfo {
    key: Arc<CertifiedKey>,
    expires: chrono::DateTime<chrono::Utc>,
    renew_before: chrono::Duration,
}

enum CertState {
    None,
    Ready(CertInfo),
    Renewing(CertInfo),
    /// Uploaded by the user, usable or not: never ordered or replaced here.
    Manual(Option<CertInfo>),
}

struct CertMutPart {
    state: CertState,
    last_error: Option<AcmeCertError>,
    next_retry_at: Option<u64>,
    /// Orders that failed for another reason than the network or the server's
    /// limits while there was no usable certificate.
    refused_orders: u32,
}

impl CertMutPart {
    fn is_stopped(&self) -> bool {
        matches!(self.state, CertState::None) && self.refused_orders >= MAX_REFUSED_ORDERS
    }
}

/// Outlives the gateway: a computer that is switched off at night would never stop.
#[derive(Default, Serialize, Deserialize)]
struct RefusedOrders {
    count: u32,
    last_error: Option<AcmeCertError>,
}

const REFUSED_ORDERS_FILE: &str = "refused_orders.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CertCheck {
    Current,
    OrderNeeded,
    Manual,
}

#[cfg(not(test))]
const MANUAL_CHECK_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(test)]
const MANUAL_CHECK_INTERVAL: Duration = Duration::from_millis(20);
const MAX_ERROR_CHARS: usize = 1000;
const MAX_RETRY_SECS: u64 = 600;
/// While the installed certificate is good for longer than a day. Let's Encrypt
/// pauses a name after 1152 failed validations in a row: 10 days of retries every
/// 10 minutes, less than the renewal window of a 90-day certificate.
const MAX_EARLY_RETRY_SECS: u64 = 3600;
/// About a day. After that somebody has to change something first.
const MAX_REFUSED_ORDERS: u32 = 144;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AcmeCertState {
    None,
    Ordering,
    Ready,
    Renewing,
    Manual,
    /// Refused too often without a usable certificate; ordered again when asked to.
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetryWait {
    Elapsed,
    Restarted,
    /// A certificate installed by someone else.
    Superseded,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AcmeCertError {
    pub message: String,
    /// Unix seconds.
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AcmeCertStatus {
    pub host: String,
    pub state: AcmeCertState,
    pub last_error: Option<AcmeCertError>,
    /// Unix seconds.
    pub next_retry_at: Option<u64>,
    pub installed: Option<InstalledCertificate>,
}

fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

lazy_static::lazy_static! {
    // Configuration reloads create separate managers. Their per-stub task handles
    // cannot prevent simultaneous orders for the same domain.
    static ref CERT_ORDER_LOCKS: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>> =
        Mutex::new(HashMap::new());
}

fn cert_order_lock(domain: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = CERT_ORDER_LOCKS.lock().unwrap();
    locks.retain(|_, lock| lock.strong_count() > 0);
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    if let Some(lock) = locks.get(&domain).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(domain, Arc::downgrade(&lock));
    lock
}

struct CertStubInner {
    acme_item: AcmeItem,
    work_dir: PathBuf,
    identity_roots: IdentityRoots,
    acme_client: AcmeClient,
    responder: AcmeChallengeResponderRef,
    renew_before_expiry: Option<chrono::Duration>,
    order_lock: Arc<tokio::sync::Mutex<()>>,
    restart: tokio::sync::Notify,
    mut_part: Mutex<CertMutPart>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for CertStubInner {
    fn drop(&mut self) {
        debug!("drop CertStubInner, stub: {:#?}", self.acme_item);
        if let Some(handle) = self.handle.lock().unwrap().take() {
            if !handle.is_finished() {
                handle.abort();
            }
        }
    }
}
pub struct CertStub {
    inner: Arc<CertStubInner>,
}

impl Clone for CertStub {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl std::fmt::Display for CertStub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertStub domains: {:?}", self.inner.acme_item)
    }
}

impl CertStub {
    fn new(
        acme_item: AcmeItem,
        work_dir: PathBuf,
        identity_roots: IdentityRoots,
        acme_client: AcmeClient,
        responder: AcmeChallengeResponderRef,
        renew_before_expiry: Option<chrono::Duration>,
    ) -> Self {
        let refused = std::fs::read(work_dir.join(REFUSED_ORDERS_FILE))
            .ok()
            .and_then(|content| serde_json::from_slice::<RefusedOrders>(&content).ok())
            .unwrap_or_default();
        Self {
            inner: Arc::new(CertStubInner {
                order_lock: cert_order_lock(&acme_item.domain),
                acme_item,
                work_dir,
                identity_roots,
                acme_client,
                responder,
                renew_before_expiry,
                restart: tokio::sync::Notify::new(),
                mut_part: Mutex::new(CertMutPart {
                    state: CertState::None,
                    last_error: refused.last_error,
                    next_retry_at: None,
                    refused_orders: refused.count,
                }),
                handle: Mutex::new(None),
            }),
        }
    }

    fn create_certified_key(cert_data: &[u8], key_data: &[u8]) -> Result<CertifiedKey> {
        let mut cert_chain = vec![];
        for cert in rustls_pemfile::certs(&mut &*cert_data) {
            cert_chain.push(cert?);
        }

        let mut keys = vec![];
        for key in rustls_pemfile::pkcs8_private_keys(&mut &*key_data) {
            keys.push(key?);
        }

        if keys.is_empty() {
            return Err(anyhow::anyhow!("No private key found"));
        }

        let key = PrivateKeyDer::Pkcs8(keys.remove(0));

        let signing_key =
            any_supported_type(&key).map_err(|e| anyhow::anyhow!("Invalid private key: {}", e))?;

        Ok(CertifiedKey::new(cert_chain, signing_key))
    }

    // A configured period that is not shorter than the certificate's lifetime would
    // renew it at every check.
    fn renewal_period(
        configured: Option<chrono::Duration>,
        lifetime: chrono::Duration,
    ) -> chrono::Duration {
        configured
            .filter(|configured| *configured < lifetime)
            .unwrap_or(lifetime / 3)
    }

    fn cert_info(&self, cert_data: &[u8], key_data: &[u8]) -> Result<CertInfo> {
        let key = Self::create_certified_key(cert_data, key_data)?;
        let leaf = key
            .cert
            .first()
            .ok_or_else(|| anyhow::anyhow!("No certificate found"))?;
        let validity = certificate_summary(leaf)?;
        let lifetime =
            chrono::Duration::seconds(validity.not_after as i64 - validity.not_before as i64);
        Ok(CertInfo {
            expires: chrono::DateTime::from_timestamp(validity.not_after as i64, 0)
                .ok_or_else(|| anyhow::anyhow!("Invalid certificate expiry"))?,
            renew_before: Self::renewal_period(self.inner.renew_before_expiry, lifetime),
            key: Arc::new(key),
        })
    }

    pub fn get_cert(&self) -> Option<Arc<CertifiedKey>> {
        let mut_part = self.inner.mut_part.lock().unwrap();
        match &mut_part.state {
            CertState::Ready(info) | CertState::Renewing(info) | CertState::Manual(Some(info))
                if chrono::Utc::now() < info.expires =>
            {
                Some(info.key.clone())
            }
            _ => None,
        }
    }

    fn status(&self) -> AcmeCertStatus {
        let working = self
            .inner
            .handle
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|handle| !handle.is_finished());
        let installed =
            installed_certificate(&self.inner.identity_roots, self.inner.acme_item.identity())
                .unwrap_or_else(|e| {
                    warn!("read installed certificate failed, stub: {}, {}", self, e);
                    None
                });
        let mut_part = self.inner.mut_part.lock().unwrap();
        AcmeCertStatus {
            host: self.inner.acme_item.domain.clone(),
            state: match &mut_part.state {
                // Uploaded since the last check.
                _ if self.is_manual() => AcmeCertState::Manual,
                _ if mut_part.is_stopped() => AcmeCertState::Stopped,
                CertState::None if working => AcmeCertState::Ordering,
                CertState::None => AcmeCertState::None,
                CertState::Ready(_) => AcmeCertState::Ready,
                CertState::Renewing(_) => AcmeCertState::Renewing,
                CertState::Manual(_) => AcmeCertState::Manual,
            },
            last_error: mut_part.last_error.clone(),
            next_retry_at: mut_part.next_retry_at,
            installed,
        }
    }

    pub fn load_cert(&self) {
        let mut handle = self.inner.handle.lock().unwrap();
        if handle.is_some() && !handle.as_ref().unwrap().is_finished() {
            return;
        }

        let stub = self.clone();
        handle.replace(task::spawn(async move {
            if let Err(e) = stub.start_order().await {
                error!("load cert failed, stub: {}, {}", stub, e);
            }
        }));
    }

    // Re-read under order_lock before ordering: another manager may have installed
    // a certificate while we waited, or the user uploaded one.
    fn refresh_cert(&self) -> Result<CertCheck> {
        let info = self.load_identity_cert_info()?;
        let roots = &self.inner.identity_roots;
        let identity = self.inner.acme_item.identity();
        let (state, check) = if self.is_manual() {
            (CertState::Manual(info), CertCheck::Manual)
        } else {
            match info {
                Some(info)
                    if Self::cert_needs_renewal(&info) || reissue_requested(roots, identity) =>
                {
                    (CertState::Renewing(info), CertCheck::OrderNeeded)
                }
                Some(info) => (CertState::Ready(info), CertCheck::Current),
                None => (CertState::None, CertCheck::OrderNeeded),
            }
        };
        let mut mut_part = self.inner.mut_part.lock().unwrap();
        mut_part.state = state;
        if check != CertCheck::OrderNeeded {
            self.clear_failures(&mut mut_part);
        }
        Ok(check)
    }

    fn clear_failures(&self, mut_part: &mut CertMutPart) {
        mut_part.last_error = None;
        self.clear_refused(mut_part);
    }

    fn clear_refused(&self, mut_part: &mut CertMutPart) {
        mut_part.next_retry_at = None;
        if std::mem::take(&mut mut_part.refused_orders) > 0 {
            let path = self.inner.work_dir.join(REFUSED_ORDERS_FILE);
            if let Err(e) = std::fs::remove_file(&path) {
                warn!("remove {} failed: {}", path.display(), e);
            }
        }
    }

    // Being offline, and limits that pass, are no reason to stop.
    fn counts_as_refused(error: &anyhow::Error) -> bool {
        match error.downcast_ref::<AcmeHttpError>() {
            Some(error) => error.is_refusal(),
            None => !error.chain().any(|cause| cause.is::<reqwest::Error>()),
        }
    }

    // Returns false when it is not tried again by itself.
    fn note_failure(&self, error: &anyhow::Error, retry_delay: Duration) -> bool {
        let mut mut_part = self.inner.mut_part.lock().unwrap();
        mut_part.last_error = Some(AcmeCertError {
            message: format!("{error:#}").chars().take(MAX_ERROR_CHARS).collect(),
            at: unix_now(),
        });
        if matches!(mut_part.state, CertState::None) && Self::counts_as_refused(error) {
            mut_part.refused_orders += 1;
            let refused = RefusedOrders {
                count: mut_part.refused_orders,
                last_error: mut_part.last_error.clone(),
            };
            let path = self.inner.work_dir.join(REFUSED_ORDERS_FILE);
            let saved = serde_json::to_vec(&refused)
                .map_err(anyhow::Error::from)
                .and_then(|content| Ok(std::fs::write(&path, content)?));
            if let Err(e) = saved {
                warn!("save {} failed: {}", path.display(), e);
            }
        }
        let stopped = mut_part.is_stopped();
        mut_part.next_retry_at =
            (!stopped).then(|| unix_now().saturating_add(retry_delay.as_secs()));
        !stopped
    }

    /// Orders again now what is failing or was stopped.
    fn restart(&self) {
        self.clear_refused(&mut self.inner.mut_part.lock().unwrap());
        self.inner.restart.notify_one();
        self.load_cert();
    }

    // The uploaded certificate of exactly this host. A manual wildcard certificate
    // of the parent name does not stop this host from getting its own.
    fn is_manual(&self) -> bool {
        certificate_manager(&self.inner.identity_roots, self.inner.acme_item.identity())
            == Some(CertManager::Manual)
    }

    fn load_identity_cert_info(&self) -> Result<Option<CertInfo>> {
        let identity = self.inner.acme_item.identity();
        let cert_match = match self.inner.identity_roots.find_public_file(
            identity,
            IdentityUsage::Server,
            IdentityMaterial::Fullchain,
        ) {
            Ok(cert_match) => cert_match,
            Err(e) => {
                debug!(
                    "find identity fullchain failed, stub: {}, identity: {}, {}",
                    self, identity, e
                );
                return Ok(None);
            }
        };
        let key_path = identity_private_key_path(&self.inner.identity_roots, &cert_match.dir_name);
        let cert_data = match std::fs::read(&cert_match.path) {
            Ok(cert_data) => cert_data,
            Err(e) => {
                debug!(
                    "read identity fullchain failed, stub: {}, path: {}, {}",
                    self,
                    cert_match.path.display(),
                    e
                );
                return Ok(None);
            }
        };
        let key_data = match std::fs::read(&key_path) {
            Ok(key_data) => key_data,
            Err(e) => {
                debug!(
                    "read identity private key failed, stub: {}, path: {}, {}",
                    self,
                    key_path.display(),
                    e
                );
                return Ok(None);
            }
        };
        let certificates = match X509::stack_from_pem(&cert_data) {
            Ok(certificates) => certificates,
            Err(e) => {
                debug!(
                    "parse identity fullchain failed, stub: {}, path: {}, {}",
                    self,
                    cert_match.path.display(),
                    e
                );
                return Ok(None);
            }
        };
        let Some(leaf) = certificates.first() else {
            debug!(
                "identity fullchain is empty, stub: {}, path: {}",
                self,
                cert_match.path.display()
            );
            return Ok(None);
        };
        let private_key = match PKey::private_key_from_pem(&key_data) {
            Ok(private_key) => private_key,
            Err(e) => {
                debug!(
                    "parse identity private key failed, stub: {}, path: {}, {}",
                    self,
                    key_path.display(),
                    e
                );
                return Ok(None);
            }
        };
        if let Err(e) = validate_identity_certificate(
            &self.inner.identity_roots,
            identity,
            &self.inner.acme_item.domain,
            leaf,
            &private_key,
        ) {
            debug!(
                "identity certificate validation failed, stub: {}, identity: {}, fullchain: {}, key: {}, {}",
                self,
                identity,
                cert_match.path.display(),
                key_path.display(),
                e
            );
            return Ok(None);
        }
        let info = match self.cert_info(&cert_data, &key_data) {
            Ok(info) => info,
            Err(e) => {
                debug!(
                    "parse identity certificate/key failed, stub: {}, fullchain: {}, key: {}, {}",
                    self,
                    cert_match.path.display(),
                    key_path.display(),
                    e
                );
                return Ok(None);
            }
        };

        info!(
            "load identity cert success, stub: {}, identity: {}, fullchain: {}, key: {}, expires: {}",
            self,
            identity,
            cert_match.path.display(),
            key_path.display(),
            info.expires
        );
        Ok(Some(info))
    }

    fn cert_needs_renewal(info: &CertInfo) -> bool {
        chrono::Utc::now() >= info.expires - info.renew_before
    }

    // Returns false when the order was overtaken by an uploaded certificate.
    async fn order_inner(&self, issued_cert: &mut Option<(Vec<u8>, Vec<u8>)>) -> Result<bool> {
        if issued_cert.is_none() {
            let mut order = AcmeOrderSession::new(
                self.inner.acme_item.domain.clone(),
                self.inner.acme_client.clone(),
                self.inner.responder.clone(),
            );
            *issued_cert = Some(order.start().await?);
        }
        if self.is_manual() {
            info!(
                "discard issued cert, stub: {} has a manual certificate",
                self
            );
            return Ok(false);
        }
        // An installation failure must retry the downloaded certificate, not
        // consume another issuance for the same identifiers.
        let (cert_data, key_data) = issued_cert.as_ref().unwrap();
        let info = self.cert_info(cert_data, key_data)?;

        install_acme_certificate(
            &self.inner.identity_roots,
            self.inner.acme_item.identity(),
            &self.inner.acme_item.domain,
            &self.inner.work_dir,
            cert_data,
            key_data,
            info.renew_before,
        )?;

        info!(
            "install identity cert success, stub: {}, identity: {}, expires: {}",
            self,
            self.inner.acme_item.identity(),
            info.expires
        );

        {
            let mut mut_part = self.inner.mut_part.lock().unwrap();
            mut_part.state = CertState::Ready(info);
            self.clear_failures(&mut mut_part);
        }

        Ok(true)
    }

    async fn start_order(&self) -> Result<()> {
        loop {
            // Make an existing certificate available even while another manager is
            // renewing it and holds the order lock.
            match self.refresh_cert()? {
                CertCheck::Current => return Ok(()),
                CertCheck::OrderNeeded => {
                    if self.inner.mut_part.lock().unwrap().is_stopped() {
                        let _ = tokio::time::timeout(
                            MANUAL_CHECK_INTERVAL,
                            self.inner.restart.notified(),
                        )
                        .await;
                        continue;
                    }
                }
                CertCheck::Manual => {
                    while self.is_manual() {
                        tokio::time::sleep(MANUAL_CHECK_INTERVAL).await;
                    }
                    continue;
                }
            }
            if self.order_until_installed().await? {
                return Ok(());
            }
        }
    }

    // Returns false when the certificate turned out to be managed by the user, or
    // the order was refused too often.
    async fn order_until_installed(&self) -> Result<bool> {
        let _order_guard = self.inner.order_lock.lock().await;
        let mut interval = 15;
        let mut issued_cert = None;
        loop {
            match self.refresh_cert()? {
                CertCheck::Current => return Ok(true),
                CertCheck::Manual => return Ok(false),
                CertCheck::OrderNeeded => {}
            }
            let result = self.order_inner(&mut issued_cert).await;

            match result {
                Ok(installed) => return Ok(installed),
                Err(e) => {
                    interval = (interval * 2).min(self.max_retry_secs());
                    let retry_delay = e
                        .downcast_ref::<AcmeHttpError>()
                        .and_then(|error| error.retry_after)
                        .unwrap_or_default()
                        .max(Duration::from_secs(interval));
                    error!(
                        "order cert failed, stub: {}, {:#}; retry in {:?}",
                        self, e, retry_delay
                    );
                    if !self.note_failure(&e, retry_delay) {
                        error!("order cert stopped, stub: {}", self);
                        return Ok(false);
                    }
                    match self.wait_for_retry(retry_delay).await? {
                        RetryWait::Elapsed => {}
                        RetryWait::Restarted => interval = 15,
                        RetryWait::Superseded => {
                            return Ok(self.refresh_cert()? == CertCheck::Current);
                        }
                    }
                }
            }
        }
    }

    fn max_retry_secs(&self) -> u64 {
        match &self.inner.mut_part.lock().unwrap().state {
            CertState::Renewing(info)
                if info.expires - chrono::Utc::now() > chrono::Duration::days(1) =>
            {
                MAX_EARLY_RETRY_SECS
            }
            _ => MAX_RETRY_SECS,
        }
    }

    async fn wait_for_retry(&self, retry_delay: Duration) -> Result<RetryWait> {
        let retry_at = tokio::time::Instant::now() + retry_delay;
        loop {
            let check_at = retry_at.min(tokio::time::Instant::now() + Duration::from_secs(60));
            let restarted = tokio::time::timeout_at(check_at, self.inner.restart.notified())
                .await
                .is_ok();
            if self.refresh_cert()? != CertCheck::OrderNeeded {
                return Ok(RetryWait::Superseded);
            }
            if restarted {
                return Ok(RetryWait::Restarted);
            }
            if tokio::time::Instant::now() >= retry_at {
                return Ok(RetryWait::Elapsed);
            }
        }
    }

    fn cancel_load(&self) {
        if let Some(handle) = self.inner.handle.lock().unwrap().take() {
            handle.abort();
        }
    }
}

fn identity_private_key_path(roots: &IdentityRoots, dir_name: &str) -> PathBuf {
    roots
        .security_root
        .join(dir_name)
        .join("server.private.pem")
}

#[derive(Clone, Debug)]
pub struct AcmeItem {
    domain: String,
    identity: Option<String>,
    identity_manager: Option<AcmeIdentityConfig>,
    challenge_type: ChallengeType,
    data: Option<serde_json::Value>,
}

impl AcmeItem {
    pub fn new(
        domain: String,
        challenge_type: ChallengeType,
        data: Option<serde_json::Value>,
    ) -> Self {
        Self {
            domain,
            identity: None,
            identity_manager: None,
            challenge_type,
            data,
        }
    }

    pub fn with_identity(
        mut self,
        identity: Option<String>,
        identity_manager: Option<AcmeIdentityConfig>,
    ) -> Self {
        self.identity = identity;
        self.identity_manager = identity_manager;
        self
    }

    pub fn identity(&self) -> &str {
        self.identity.as_deref().unwrap_or(self.domain.as_str())
    }

    fn identity_roots(
        &self,
        default_identity_manager: &Option<AcmeIdentityConfig>,
    ) -> Result<IdentityRoots> {
        let config = self
            .identity_manager
            .as_ref()
            .or(default_identity_manager.as_ref());
        match config {
            Some(config) => config.to_roots(),
            None => IdentityRoots::from_env_or_buckyos_root()
                .map_err(|e| anyhow::anyhow!("load default identity roots failed: {}", e)),
        }
    }
}

#[callback_trait::callback_trait]
pub trait DnsProvider: Send + Sync + 'static {
    async fn call(&self, op: String, domain: String, key_hash: String) -> Result<()>;
}
pub type DnsProviderRef = Arc<dyn DnsProvider>;

pub struct ExternalDnsProvider {
    name: String,
    provider_params: Value,
    js_pkg_manager: JsPkgManagerRef,
}

impl ExternalDnsProvider {
    pub fn new(
        js_pkg_manager: JsPkgManagerRef,
        name: impl Into<String>,
        provider_params: Value,
    ) -> Arc<Self> {
        Arc::new(Self {
            name: name.into(),
            provider_params,
            js_pkg_manager,
        })
    }
}

#[async_trait::async_trait]
impl DnsProvider for ExternalDnsProvider {
    async fn call(&self, op: String, domain: String, key_hash: String) -> Result<()> {
        let pkg = self
            .js_pkg_manager
            .get_pkg(self.name.clone())
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        pkg.run_with_json(vec![
            Value::String(op),
            self.provider_params.clone(),
            Value::String(domain),
            Value::String(key_hash),
        ])
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait DnsProviderFactory: Send + Sync + 'static {
    async fn create(
        &self,
        acme_mgr: Weak<AcmeCertManager>,
        params: serde_json::Value,
    ) -> Result<DnsProviderRef>;

    fn propagation_delay(&self) -> Duration {
        Duration::ZERO
    }

    /// Returns once the CA can be asked to look up the challenge record `domain`
    /// with the value `key_hash`: after the fixed delay, unless the factory is able
    /// to check. An error fails the order.
    async fn wait_propagation(&self, domain: &str, _key_hash: &str) -> Result<()> {
        let delay = self.propagation_delay();
        if !delay.is_zero() {
            info!(
                "wait {:?} for ACME challenge propagation: {}",
                delay, domain
            );
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }

    /// Use the parameters of the manager handling this order. Factories can
    /// be shared between gateway instances and overlapping config reloads.
    async fn wait_configured_propagation(
        &self,
        domain: &str,
        key_hash: &str,
        _params: &Value,
    ) -> Result<()> {
        self.wait_propagation(domain, key_hash).await
    }
}
pub type DnsProviderFactoryRef = Arc<dyn DnsProviderFactory>;

lazy_static::lazy_static! {
    static ref DNS_PROVIDER_FACTORYS: RwLock<HashMap<String, DnsProviderFactoryRef>> = RwLock::new(HashMap::new());
}

#[derive(Serialize, Deserialize)]
struct DnsProviderInfo {
    pub dns_provider: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct AcmeIdentityConfig {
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

impl AcmeIdentityConfig {
    fn to_roots(&self) -> Result<IdentityRoots> {
        let mut roots = IdentityRoots::from_env_or_buckyos_root()
            .map_err(|e| anyhow::anyhow!("load default identity roots failed: {}", e))?;
        if let Some(public_root_path) = self.public_root_path.as_ref() {
            roots.public_root = PathBuf::from(public_root_path);
        }
        if let Some(security_root_path) = self.security_root_path.as_ref() {
            roots.security_root = PathBuf::from(security_root_path);
        }
        Ok(roots)
    }
}

pub struct AcmeCertManager {
    config: CertManagerConfig,
    acme_client: AcmeClient,
    certs: RwLock<HashMap<String, CertStub>>,
    check_handler: Mutex<Option<JoinHandle<()>>>,
    responder: Mutex<Option<AcmeChallengeResponderRef>>,
    challenge_certs: Mutex<HashMap<String, Arc<sign::CertifiedKey>>>,
    http_challenges: Mutex<HashMap<String, String>>,
    dns_providers: RwLock<HashMap<String, DnsProviderRef>>,
    dns_provider_factories: RwLock<HashMap<String, DnsProviderFactoryRef>>,
}

pub type AcmeCertManagerRef = Arc<AcmeCertManager>;

#[derive(Clone, Debug, Deserialize)]
pub struct CertManagerConfig {
    pub eab: Option<crate::EabConfig>,
    pub account: Option<String>,
    pub acme_server: String,
    pub dns_providers: Option<HashMap<String, serde_json::Value>>,
    pub keystore_path: String,
    pub dns_provider_path: Option<String>,
    pub identity_manager: Option<AcmeIdentityConfig>,
    #[serde(default = "default_check_interval")]
    pub check_interval: chrono::Duration, // 检查证书的时间间隔
    /// 过期前多久开始续期，不填为证书有效期的三分之一
    pub renew_before_expiry: Option<chrono::Duration>,
}

fn default_check_interval() -> chrono::Duration {
    chrono::Duration::hours(12) // 默认每12小时检查一次
}

impl Default for CertManagerConfig {
    fn default() -> Self {
        Self {
            eab: None,
            account: None,
            acme_server: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            dns_providers: None,
            keystore_path: String::new(),
            dns_provider_path: None,
            identity_manager: None,
            check_interval: default_check_interval(),
            renew_before_expiry: None,
        }
    }
}

impl std::fmt::Display for AcmeCertManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertManager")
    }
}

impl Drop for AcmeCertManager {
    fn drop(&mut self) {
        debug!("drop cert manager, {}", self);
        let mut check_handler = self.check_handler.lock().unwrap();
        if let Some(handler) = check_handler.take() {
            handler.abort();
        }
        // Workers own a CertStub clone, so CertStubInner::drop alone cannot
        // cancel a retry loop when this manager is replaced during a reload.
        for cert in self.certs.read().unwrap().values() {
            cert.cancel_load();
        }
    }
}

impl AcmeCertManager {
    pub fn register_dns_provider_factory(name: impl Into<String>, factory: DnsProviderFactoryRef) {
        DNS_PROVIDER_FACTORYS
            .write()
            .unwrap()
            .insert(name.into(), factory);
    }

    async fn legacy_account(config: &CertManagerConfig) -> AcmeAccount {
        let account_path = buckyos_kit::path_join(&config.keystore_path, "acme_account.json");
        match AcmeAccount::from_file(&*account_path).await {
            Ok(account) => {
                info!(
                    "Loading ACME account from {}",
                    account_path.to_str().unwrap()
                );
                match config.account.clone() {
                    Some(account_name) => {
                        if account_name.as_str() != account.email() {
                            let account = AcmeAccount::new(account_name);
                            if let Err(e) = account.save_to_file(&*account_path).await {
                                error!("Failed to save ACME account: {}", e);
                            }
                            account
                        } else {
                            account
                        }
                    }
                    None => account,
                }
            }
            Err(_) => {
                let account = match config.account.clone() {
                    Some(account_name) => AcmeAccount::new(account_name),
                    None => {
                        // 生成随机邮箱并创建新账号
                        let random_str = rand::rng().random_range(0..1000000);
                        let random_domain = rand::rng().random_range(0..1000000);
                        let email = format!("{}@{}.com", random_str, random_domain);
                        info!("Generated random email address: {}", email);

                        let account = AcmeAccount::new(email);
                        account
                    }
                };
                if let Err(e) = account.save_to_file(&*account_path).await {
                    error!("Failed to save ACME account: {}", e);
                }
                account
            }
        }
    }

    pub async fn create(config: CertManagerConfig) -> Result<AcmeCertManagerRef> {
        info!("create cert manager, config: {:?}", config);

        if !Path::new(config.keystore_path.as_str()).exists() {
            tokio::fs::create_dir_all(config.keystore_path.as_str())
                .await
                .map_err(|e| {
                    error!("Failed to create keystore path: {}", e);
                    e
                })?;
        }

        let acme_client = if let Some(eab) = &config.eab {
            let (account, registration) = crate::eab::EabRegistration::open(
                eab,
                &config.acme_server,
                Path::new(&config.keystore_path),
                config.account.as_deref(),
            )?;
            AcmeClient::with_registration(account, config.acme_server.clone(), Some(registration))?
        } else {
            let account = Self::legacy_account(&config).await;
            AcmeClient::new(account, config.acme_server.clone()).await?
        };

        let mut dns_providers = HashMap::<String, DnsProviderRef>::new();
        let mut dns_provider_factories = HashMap::<String, DnsProviderFactoryRef>::new();
        let manager = AcmeCertManagerRef::new(Self {
            config: config.clone(),
            acme_client,
            certs: RwLock::new(HashMap::new()),
            check_handler: Mutex::new(None),
            responder: Mutex::new(None),
            challenge_certs: Mutex::new(Default::default()),
            http_challenges: Mutex::new(Default::default()),
            dns_providers: RwLock::new(dns_providers.clone()),
            dns_provider_factories: RwLock::new(dns_provider_factories.clone()),
        });

        if let Some(dns_providers_config) = &config.dns_providers {
            let provider_manager = if config.dns_provider_path.is_some() {
                let dns_provider_path =
                    Path::new(config.dns_provider_path.as_ref().unwrap()).to_path_buf();
                let js_pkg_manager = JsPkgManager::new(dns_provider_path);
                Some(js_pkg_manager)
            } else {
                None
            };
            for (name, provider_config) in dns_providers_config.iter() {
                let factory = { DNS_PROVIDER_FACTORYS.read().unwrap().get(name).cloned() };
                if let Some(factory) = factory {
                    let provider = factory
                        .create(Arc::downgrade(&manager), provider_config.clone())
                        .await?;
                    dns_providers.insert(name.clone(), provider);
                    dns_provider_factories.insert(name.clone(), factory);
                } else {
                    if provider_manager.is_some() {
                        let provider = ExternalDnsProvider::new(
                            provider_manager.as_ref().unwrap().clone(),
                            name.as_str(),
                            provider_config.clone(),
                        );
                        dns_providers.insert(name.clone(), provider);
                    }
                }
            }
        }
        {
            manager.dns_providers.write().unwrap().extend(dns_providers);
            manager
                .dns_provider_factories
                .write()
                .unwrap()
                .extend(dns_provider_factories);
        }

        {
            let mut responder = manager.responder.lock().unwrap();
            *responder = Some(Arc::new(DefaultChallengeResponder::new(manager.clone())));
        }
        // 启动定期检查任务
        {
            let weak_manager = Arc::downgrade(&manager);
            let handle: JoinHandle<()> = tokio::spawn(async move {
                let check_interval =
                    tokio::time::Duration::from_secs(config.check_interval.num_seconds() as u64);
                let mut interval = tokio::time::interval(check_interval);
                loop {
                    interval.tick().await;
                    if let Some(manager) = weak_manager.upgrade() {
                        if let Err(e) = manager.check_all_certs() {
                            error!("check certs failed: {}", e);
                        }
                    }
                }
            });
            *manager.check_handler.lock().unwrap() = Some(handle);
        }

        Ok(manager)
    }

    pub fn register_dns_provider(&self, name: impl Into<String>, provider: impl DnsProvider) {
        self.dns_providers
            .write()
            .unwrap()
            .insert(name.into(), Arc::new(provider));
    }

    pub fn add_acme_item(&self, item: AcmeItem) -> Result<()> {
        let work_dir = buckyos_kit::path_join(
            &self.config.keystore_path,
            &sanitize_path_component(&item.domain),
        );
        if !work_dir.exists() {
            if let Err(e) = std::fs::create_dir_all(&work_dir) {
                error!(
                    "Failed to create certificate storage directory: {} {}",
                    e,
                    work_dir.to_str().unwrap()
                );
                return Err(anyhow::anyhow!(
                    "Failed to create certificate storage directory: {}",
                    e
                ));
            }
        }

        let responder = { self.responder.lock().unwrap().clone().unwrap() };
        let identity_roots = item.identity_roots(&self.config.identity_manager)?;
        let mut certs = self.certs.write().unwrap();
        if certs.contains_key(&item.domain) {
            return Ok(());
        }
        let domain = item.domain.clone();
        let cert_stub = CertStub::new(
            item,
            work_dir,
            identity_roots,
            self.acme_client.clone(),
            responder,
            self.config.renew_before_expiry,
        );
        certs.insert(domain, cert_stub.clone());
        cert_stub.load_cert();
        Ok(())
    }

    pub fn get_cert_by_host(&self, host: &str) -> Option<CertStub> {
        let certs = self.certs.read().unwrap();
        let cert = certs.get(host);
        if cert.is_some() {
            info!("find tls config for host: {}", host);
            return Some(cert.unwrap().clone());
        }

        for (key, value) in certs.iter() {
            if key.starts_with("*.") {
                if host.ends_with(&key[2..]) {
                    info!("find tls config for host: {} ==> key:{}", host, key);
                    return Some(value.clone());
                }
            }
        }

        None
    }

    fn check_all_certs(&self) -> Result<()> {
        let certs = self
            .certs
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();

        for cert in certs {
            cert.load_cert();
        }
        Ok(())
    }

    pub(crate) async fn respond_challenge<'a>(
        &self,
        challenges: &'a [Challenge],
    ) -> anyhow::Result<&'a Challenge> {
        for challenge in challenges {
            let cert_stub = {
                let certs = self.certs.read().unwrap();
                certs.get(challenge.domain.as_str()).cloned()
            };
            if cert_stub.is_none() {
                continue;
            }
            let cert_stub = cert_stub.unwrap();

            match challenge.data {
                ChallengeData::TlsAlpn01 { ref cert } => {
                    if cert_stub.inner.acme_item.challenge_type == ChallengeType::TlsAlpn01 {
                        let mut challenge_certs = self.challenge_certs.lock().unwrap();
                        challenge_certs.insert(challenge.domain.clone(), cert.clone());
                        return Ok(challenge);
                    } else {
                        continue;
                    }
                }
                ChallengeData::Dns01 {
                    token: _,
                    ref key_hash,
                } => {
                    if cert_stub.inner.acme_item.challenge_type == ChallengeType::Dns01 {
                        self.call_dns_provider(&cert_stub, key_hash.as_str(), "add_challenge")
                            .await?;
                        return Ok(challenge);
                    } else {
                        continue;
                    }
                }
                ChallengeData::Http01 {
                    ref token,
                    ref key_auth,
                } => {
                    if cert_stub.inner.acme_item.challenge_type == ChallengeType::Http01 {
                        let mut http_challenges = self.http_challenges.lock().unwrap();
                        http_challenges.insert(token.clone(), key_auth.clone());
                        return Ok(challenge);
                    } else {
                        continue;
                    }
                }
            }
        }
        Err(anyhow::anyhow!("no challenge responder"))
    }

    pub fn get_auth_of_token(&self, token: &str) -> Option<String> {
        let http_challenges = self.http_challenges.lock().unwrap();
        http_challenges.get(token).cloned()
    }

    pub(crate) fn revert_challenge(self: &Arc<Self>, challenge: &Challenge) {
        match challenge.data {
            ChallengeData::TlsAlpn01 { cert: _ } => {
                let mut challenge_certs = self.challenge_certs.lock().unwrap();
                challenge_certs.remove(&challenge.domain);
            }
            ChallengeData::Dns01 {
                token: _,
                ref key_hash,
            } => {
                let cert_stub = {
                    let certs = self.certs.read().unwrap();
                    certs.get(challenge.domain.as_str()).cloned()
                };
                if cert_stub.is_none() {
                    return;
                }
                let cert_stub = cert_stub.unwrap();
                let key_hash = key_hash.to_string();
                let this = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = this
                        .call_dns_provider(&cert_stub, key_hash.as_str(), "del_challenge")
                        .await
                    {
                        error!("revert challenge failed: {}", e);
                    }
                });
            }
            ChallengeData::Http01 {
                token: _,
                key_auth: _,
            } => {
                let mut http_challenges = self.http_challenges.lock().unwrap();
                http_challenges.remove(&challenge.domain);
            }
        }
    }

    fn get_provider(&self, provider_name: &str) -> Option<DnsProviderRef> {
        let providers = self.dns_providers.read().unwrap();
        providers.get(provider_name).cloned()
    }

    fn get_dns_provider_for_cert(&self, cert_stub: &CertStub) -> Result<DnsProviderRef> {
        let provider_data = cert_stub
            .inner
            .acme_item
            .data
            .clone()
            .ok_or_else(|| anyhow::anyhow!("dns challenge provider params is empty"))?;
        let provider_info: DnsProviderInfo = serde_json::from_value(provider_data.clone())
            .map_err(|e| {
                anyhow::anyhow!(
                    "parse plugin data {} failed: {}",
                    serde_json::to_string(&provider_data).unwrap_or_default(),
                    e
                )
            })?;

        self.get_provider(provider_info.dns_provider.as_str())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "dns challenge provider {} not exists",
                    provider_info.dns_provider
                )
            })
    }

    pub(crate) async fn wait_challenge_propagation(&self, challenge: &Challenge) -> Result<()> {
        let ChallengeData::Dns01 { key_hash, .. } = &challenge.data else {
            return Ok(());
        };
        let cert_stub = {
            let certs = self.certs.read().unwrap();
            certs.get(challenge.domain.as_str()).cloned()
        };
        let Some(cert_stub) = cert_stub else {
            return Ok(());
        };
        let Some(provider) = cert_stub
            .inner
            .acme_item
            .data
            .clone()
            .and_then(|data| serde_json::from_value::<DnsProviderInfo>(data).ok())
        else {
            return Ok(());
        };
        let factory = self
            .dns_provider_factories
            .read()
            .unwrap()
            .get(&provider.dns_provider)
            .cloned();
        let Some(factory) = factory else {
            return Ok(());
        };

        let domain = dns_challenge_name(&challenge.domain);
        match self
            .config
            .dns_providers
            .as_ref()
            .and_then(|configs| configs.get(&provider.dns_provider))
        {
            Some(params) if !params.is_null() => {
                factory
                    .wait_configured_propagation(&domain, key_hash, params)
                    .await
            }
            _ => factory.wait_propagation(&domain, key_hash).await,
        }
    }

    async fn call_dns_provider(
        &self,
        cert_stub: &CertStub,
        key_hash: &str,
        op: &str,
    ) -> Result<()> {
        let provider = self.get_dns_provider_for_cert(cert_stub)?;

        provider
            .call(
                op.to_string(),
                dns_challenge_name(&cert_stub.inner.acme_item.domain),
                key_hash.to_string(),
            )
            .await
    }

    /// Orders the certificate of a host again now; false when it is not managed here.
    pub fn restart_cert(&self, host: &str) -> bool {
        let stub = self
            .certs
            .read()
            .unwrap()
            .iter()
            .find(|(domain, _)| domain.eq_ignore_ascii_case(host))
            .map(|(_, stub)| stub.clone());
        match stub {
            Some(stub) => {
                info!("restart cert order, stub: {}", stub);
                stub.restart();
                true
            }
            None => false,
        }
    }

    /// Every managed host, sorted by name.
    pub fn cert_statuses(&self) -> Vec<AcmeCertStatus> {
        let certs = self
            .certs
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut statuses = certs.iter().map(CertStub::status).collect::<Vec<_>>();
        statuses.sort_by(|a, b| a.host.cmp(&b.host));
        statuses
    }
}

/// `<domain>` and `*.<domain>` share one challenge name.
fn dns_challenge_name(domain: &str) -> String {
    format!(
        "_acme-challenge.{}",
        domain.strip_prefix("*.").unwrap_or(domain)
    )
}

impl std::fmt::Debug for AcmeCertManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertManager")
    }
}

impl ResolvesServerCert for AcmeCertManager {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        if is_tls_alpn_challenge(&client_hello) {
            let challenge_certs = self.challenge_certs.lock().unwrap();
            return if let Some(server_name) = client_hello.server_name() {
                challenge_certs.get(server_name).cloned()
            } else {
                None
            };
        }

        let server_name = client_hello.server_name().unwrap_or("").to_string();
        let cert_stub = self.get_cert_by_host(&server_name);
        if cert_stub.is_some() {
            return cert_stub.unwrap().get_cert();
        }
        None
    }
}

fn sanitize_path_component(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '*' => "_star_".to_string(),
            '?' => "_qmark_".to_string(),
            ':' => "_colon_".to_string(),
            '/' => "_slash_".to_string(),
            '\\' => "_bslash_".to_string(),
            '|' => "_pipe_".to_string(),
            '<' => "_lt_".to_string(),
            '>' => "_gt_".to_string(),
            '"' => "_quote_".to_string(),
            c => c.to_string(),
        })
        .collect()
}

#[cfg(test)]
#[path = "cert_mgr_tests.rs"]
mod tests;
