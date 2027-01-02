use crate::acme_client::{
    AcmeAccount, AcmeChallengeResponderRef, AcmeClient, AcmeHttpError, AcmeOrderSession,
};
use crate::default_challenge_responder::DefaultChallengeResponder;
use crate::{Challenge, ChallengeData, ChallengeType};
use anyhow::{Context, Result};
use cyfs_identity_cert::{
    CertManager, InstalledCertificate, acme_downloaded_at, certificate_manager, certificate_summary,
    install_downloaded_acme_certificate, installed_certificate, reissue_requested,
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
use std::io::ErrorKind;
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
    Ready,
    Renewing(chrono::DateTime<chrono::Utc>),
    Manual,
}

struct CertMutPart {
    state: CertState,
    certificates: HashMap<String, CertInfo>,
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
const PENDING_GROUP_CERTIFICATE_FILE: &str = "pending_group_certificate.json";

#[derive(Serialize, Deserialize)]
struct IssuedCertificate {
    #[serde(default)]
    group_domains: Vec<String>,
    #[serde(default)]
    downloaded_at: Option<chrono::DateTime<chrono::Utc>>,
    domains: Vec<String>,
    fullchain: Vec<u8>,
    private_key: Vec<u8>,
}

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

/// Every member is locked: a previous single-domain stub of the same name must
/// not order while the group does, and vice versa. Sorted order avoids deadlocks.
fn cert_order_locks(domains: &[String]) -> Vec<Arc<tokio::sync::Mutex<()>>> {
    let mut names = domains
        .iter()
        .map(|domain| normalize_domain(domain))
        .collect::<Vec<_>>();
    names.sort();
    names.dedup();
    names.iter().map(|domain| cert_order_lock(domain)).collect()
}

struct CertStubInner {
    acme_item: AcmeItem,
    work_dir: PathBuf,
    identity_roots: IdentityRoots,
    acme_client: AcmeClient,
    responder: AcmeChallengeResponderRef,
    renew_before_expiry: Option<chrono::Duration>,
    order_locks: Vec<Arc<tokio::sync::Mutex<()>>>,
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
#[derive(Clone)]
pub struct CertStub {
    inner: Arc<CertStubInner>,
    selected_member: String,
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
        let selected_member = normalize_domain(&acme_item.primary().host);
        Self {
            inner: Arc::new(CertStubInner {
                order_locks: cert_order_locks(&acme_item.domains()),
                acme_item,
                work_dir,
                identity_roots,
                acme_client,
                responder,
                renew_before_expiry,
                restart: tokio::sync::Notify::new(),
                mut_part: Mutex::new(CertMutPart {
                    state: CertState::None,
                    certificates: HashMap::new(),
                    last_error: refused.last_error,
                    next_retry_at: None,
                    refused_orders: refused.count,
                }),
                handle: Mutex::new(None),
            }),
            selected_member,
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

    fn cert_info(
        &self,
        cert_data: &[u8],
        key_data: &[u8],
        downloaded_at: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<CertInfo> {
        let key = Self::create_certified_key(cert_data, key_data)?;
        let leaf = key
            .cert
            .first()
            .ok_or_else(|| anyhow::anyhow!("No certificate found"))?;
        let validity = certificate_summary(leaf)?;
        let lifetime =
            chrono::Duration::seconds(validity.not_after as i64 - validity.not_before as i64);
        let expires = chrono::DateTime::from_timestamp(validity.not_after as i64, 0)
            .ok_or_else(|| anyhow::anyhow!("Invalid certificate expiry"))?;
        let mut renew_before = Self::renewal_period(self.inner.renew_before_expiry, lifetime);
        // A backdated notBefore can put a newly issued certificate inside the
        // configured window. Anchor the fallback once, never to the current check.
        if let Some(downloaded_at) = downloaded_at {
            let remaining = expires - downloaded_at;
            if remaining > chrono::Duration::zero() && renew_before >= remaining {
                renew_before = remaining / 3;
            }
        }
        Ok(CertInfo {
            expires,
            renew_before,
            key: Arc::new(key),
        })
    }

    pub fn get_cert(&self) -> Option<Arc<CertifiedKey>> {
        let mut_part = self.inner.mut_part.lock().unwrap();
        mut_part
            .certificates
            .get(&self.selected_member)
            .filter(|info| chrono::Utc::now() < info.expires)
            .map(|info| info.key.clone())
    }

    #[cfg(test)]
    fn status(&self) -> AcmeCertStatus {
        self.status_for(self.inner.acme_item.primary())
    }

    fn status_for(&self, member: &AcmeHostMember) -> AcmeCertStatus {
        let working = self
            .inner
            .handle
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|handle| !handle.is_finished());
        let identity = self.identity_for(member);
        let installed = installed_certificate(&self.inner.identity_roots, identity)
            .unwrap_or_else(|e| {
                warn!("read installed certificate failed, stub: {}, {}", self, e);
                None
            });
        let manual = self.is_member_manual(member);
        let mut_part = self.inner.mut_part.lock().unwrap();
        let usable = mut_part
            .certificates
            .get(&normalize_domain(&member.host))
            .is_some_and(|info| chrono::Utc::now() < info.expires);
        AcmeCertStatus {
            host: member.host.clone(),
            state: match mut_part.state {
                _ if manual => AcmeCertState::Manual,
                CertState::Renewing(_) if usable => AcmeCertState::Renewing,
                CertState::None if usable && working && !mut_part.is_stopped() => {
                    AcmeCertState::Renewing
                }
                _ if usable => AcmeCertState::Ready,
                _ if mut_part.is_stopped() => AcmeCertState::Stopped,
                _ if working => AcmeCertState::Ordering,
                _ => AcmeCertState::None,
            },
            last_error: if manual {
                None
            } else {
                mut_part.last_error.clone()
            },
            next_retry_at: if manual { None } else { mut_part.next_retry_at },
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

    fn identity_for<'a>(&'a self, member: &'a AcmeHostMember) -> &'a str {
        self.inner.acme_item.identity_for(member.host.as_str())
    }

    // Re-read under order_lock before ordering: another manager may have installed
    // a certificate while we waited, or the user uploaded one.
    //
    // Every member needs a certificate of its own that covers its name. Existing
    // single-domain certificates keep being served until one of them is renewed,
    // then the group is issued once and installed under every identity.
    fn refresh_cert(&self) -> Result<CertCheck> {
        let roots = &self.inner.identity_roots;
        let mut certificates = HashMap::new();
        let mut has_automatic_member = false;
        let mut missing = false;
        let mut needs_order = false;
        let mut earliest_expiry = None;
        for member in self.inner.acme_item.members() {
            let identity = self.identity_for(member);
            let info = self.load_identity_cert_info_for(&member.host, identity)?;
            if !self.is_member_manual(member) {
                has_automatic_member = true;
                match &info {
                    Some(info) => {
                        needs_order |=
                            Self::cert_needs_renewal(info) || reissue_requested(roots, identity);
                        earliest_expiry =
                            Some(earliest_expiry.map_or(info.expires, |expiry| {
                                std::cmp::min(expiry, info.expires)
                            }));
                    }
                    None => missing = true,
                }
            }
            if let Some(info) = info {
                certificates.insert(normalize_domain(&member.host), info);
            }
        }
        let (state, check) = if !has_automatic_member {
            (CertState::Manual, CertCheck::Manual)
        } else if missing {
            (CertState::None, CertCheck::OrderNeeded)
        } else if !needs_order {
            (CertState::Ready, CertCheck::Current)
        } else {
            (
                CertState::Renewing(
                    earliest_expiry.expect("every automatic member has a certificate"),
                ),
                CertCheck::OrderNeeded,
            )
        };
        let mut mut_part = self.inner.mut_part.lock().unwrap();
        mut_part.state = state;
        mut_part.certificates = certificates;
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
    fn note_failure(
        &self,
        error: &anyhow::Error,
        retry_delay: Duration,
        installing_group_certificate: bool,
    ) -> bool {
        let mut mut_part = self.inner.mut_part.lock().unwrap();
        mut_part.last_error = Some(AcmeCertError {
            message: format!("{error:#}").chars().take(MAX_ERROR_CHARS).collect(),
            at: unix_now(),
        });
        if !installing_group_certificate
            && matches!(mut_part.state, CertState::None)
            && Self::counts_as_refused(error)
        {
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
        let stopped = !installing_group_certificate && mut_part.is_stopped();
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

    fn is_member_manual(&self, member: &AcmeHostMember) -> bool {
        certificate_manager(&self.inner.identity_roots, self.identity_for(member))
            == Some(CertManager::Manual)
    }

    fn is_manual(&self) -> bool {
        self.inner
            .acme_item
            .members()
            .iter()
            .all(|member| self.is_member_manual(member))
    }

    #[cfg(test)]
    fn load_identity_cert_info(&self) -> Result<Option<CertInfo>> {
        let primary = self.inner.acme_item.primary();
        let identity = self.identity_for(primary);
        self.load_identity_cert_info_for(&primary.host, identity)
    }

    fn load_identity_cert_info_for(
        &self,
        host: &str,
        identity: &str,
    ) -> Result<Option<CertInfo>> {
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
            host,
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
        let downloaded_at =
            acme_downloaded_at(&cert_match.path.with_file_name("server.meta.json"), leaf);
        let info = match self.cert_info(&cert_data, &key_data, downloaded_at) {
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

    fn pending_group_certificate_path(&self) -> Option<PathBuf> {
        (self.inner.acme_item.members().len() > 1)
            .then(|| self.inner.work_dir.join(PENDING_GROUP_CERTIFICATE_FILE))
    }

    fn certificate_domains(&self) -> Vec<String> {
        let mut domains: Vec<_> = self
            .inner
            .acme_item
            .members()
            .iter()
            .map(|member| normalize_domain(&member.host))
            .collect();
        domains.sort_unstable();
        domains
    }

    fn automatic_domains(&self) -> Vec<String> {
        self.inner
            .acme_item
            .members()
            .iter()
            .filter(|member| !self.is_member_manual(member))
            .map(|member| normalize_domain(&member.host))
            .collect()
    }

    fn load_pending_group_certificate(&self) -> Result<Option<IssuedCertificate>> {
        let Some(path) = self.pending_group_certificate_path() else {
            return Ok(None);
        };
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("read {} failed", path.display()));
            }
        };
        let group_domains = self.certificate_domains();
        if let Ok(certificate) = serde_json::from_slice::<IssuedCertificate>(&bytes)
            && (certificate.group_domains == group_domains
                || (certificate.group_domains.is_empty() && certificate.domains == group_domains))
            && self
                .automatic_domains()
                .iter()
                .all(|domain| certificate.domains.contains(domain))
            && self
                .validate_group_certificate(&certificate)
                .is_ok_and(|info| !Self::cert_needs_renewal(&info))
        {
            return Ok(Some(certificate));
        }
        warn!(
            "discard unusable pending group certificate: {}",
            path.display()
        );
        std::fs::remove_file(&path).with_context(|| format!("remove {} failed", path.display()))?;
        Ok(None)
    }

    fn validate_group_certificate(&self, certificate: &IssuedCertificate) -> Result<CertInfo> {
        let leaf = X509::from_pem(&certificate.fullchain)?;
        let private_key = PKey::private_key_from_pem(&certificate.private_key)?;
        for member in self.inner.acme_item.members() {
            if self.is_member_manual(member) {
                continue;
            }
            validate_identity_certificate(
                &self.inner.identity_roots,
                self.identity_for(member),
                &member.host,
                &leaf,
                &private_key,
            )?;
        }
        self.cert_info(
            &certificate.fullchain,
            &certificate.private_key,
            certificate.downloaded_at,
        )
    }

    fn save_pending_group_certificate(
        &self,
        path: &Path,
        certificate: &IssuedCertificate,
    ) -> Result<()> {
        // A private temporary file keeps the key protected and publishes the pair together.
        let mut staged = tempfile::NamedTempFile::new_in(&self.inner.work_dir)?;
        serde_json::to_writer(staged.as_file_mut(), certificate)?;
        staged.as_file().sync_all()?;
        staged.persist(path)?;
        #[cfg(unix)]
        std::fs::File::open(&self.inner.work_dir)?.sync_all()?;
        Ok(())
    }

    // Returns false when the order was overtaken by an uploaded certificate.
    async fn order_inner(&self, issued_cert: &mut Option<IssuedCertificate>) -> Result<bool> {
        let mut domains = self.automatic_domains();
        if domains.is_empty() {
            info!(
                "skip acme order, stub: {} has a manual certificate",
                self
            );
            return Ok(false);
        }
        if issued_cert.is_none() {
            let mut order = AcmeOrderSession::new(
                domains.clone(),
                self.inner.acme_client.clone(),
                self.inner.responder.clone(),
            );
            let (fullchain, private_key) = order.start().await?;
            *issued_cert = Some(IssuedCertificate {
                group_domains: self.certificate_domains(),
                downloaded_at: Some(chrono::Utc::now()),
                domains,
                fullchain,
                private_key,
            });
            domains = self.automatic_domains();
        }
        if domains.is_empty() {
            info!(
                "discard issued cert, stub: {} has a manual certificate",
                self
            );
            return Ok(false);
        }
        // An installation failure must retry the downloaded certificate, not
        // consume another issuance for the same identifiers.
        let certificate = issued_cert.as_ref().unwrap();
        let pending_path = self.pending_group_certificate_path();
        if !domains
            .iter()
            .all(|domain| certificate.domains.contains(domain))
        {
            if let Some(path) = &pending_path {
                match std::fs::remove_file(path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error)
                            .with_context(|| format!("remove {} failed", path.display()));
                    }
                }
            }
            return Ok(false);
        }
        let info = if let Some(path) = &pending_path
            && !path.try_exists()?
        {
            let info = self.validate_group_certificate(certificate)?;
            self.save_pending_group_certificate(path, certificate)
                .with_context(|| {
                    format!("persist pending group certificate at {}", path.display())
                })?;
            info
        } else {
            self.cert_info(
                &certificate.fullchain,
                &certificate.private_key,
                certificate.downloaded_at,
            )?
        };

        let mut installed_dirs = std::collections::HashSet::new();
        for member in self.inner.acme_item.members() {
            if !domains.contains(&normalize_domain(&member.host)) || self.is_member_manual(member) {
                continue;
            }
            let identity = self.identity_for(member);
            let dir = self
                .inner
                .identity_roots
                .dir_name(identity)
                .map_err(|e| anyhow::anyhow!("calculate identity directory failed: {}", e))?;
            if !installed_dirs.insert(dir) {
                continue;
            }
            install_downloaded_acme_certificate(
                &self.inner.identity_roots,
                identity,
                &member.host,
                &self.inner.work_dir,
                &certificate.fullchain,
                &certificate.private_key,
                info.renew_before,
                certificate.downloaded_at,
            )?;

            info!(
                "install identity cert success, stub: {}, identity: {}, expires: {}",
                self, identity, info.expires
            );
        }

        if let Some(path) = &pending_path
            && let Err(error) = std::fs::remove_file(path)
            && error.kind() != ErrorKind::NotFound
        {
            warn!("remove {} failed: {}", path.display(), error);
        }

        // A successful installation ends this check even if the renewal
        // threshold was crossed during installation. Never immediately reorder.
        self.refresh_cert()?;
        Ok(true)
    }

    async fn start_order(&self) -> Result<()> {
        loop {
            // Make an existing certificate available even while another manager is
            // renewing it and holds the order lock.
            let pending = self
                .pending_group_certificate_path()
                .is_some_and(|path| path.exists());
            match self.refresh_cert()? {
                CertCheck::Current if !pending => return Ok(()),
                CertCheck::Current => {}
                CertCheck::OrderNeeded => {
                    if !pending && self.inner.mut_part.lock().unwrap().is_stopped() {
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
        let mut order_guards = Vec::with_capacity(self.inner.order_locks.len());
        for lock in &self.inner.order_locks {
            order_guards.push(lock.lock().await);
        }
        let _order_guards = order_guards;
        let mut interval = 15;
        let pending_path = self.pending_group_certificate_path();
        let mut issued_cert = None;
        loop {
            if issued_cert.is_none() {
                issued_cert = self.load_pending_group_certificate()?;
            }
            match self.refresh_cert()? {
                CertCheck::Current if issued_cert.is_none() => return Ok(true),
                CertCheck::Manual => return Ok(false),
                CertCheck::OrderNeeded
                    if issued_cert.is_none()
                        && self.inner.mut_part.lock().unwrap().is_stopped() =>
                {
                    return Ok(false);
                }
                _ => {}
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
                    let installing_group_certificate =
                        issued_cert.is_some() && pending_path.is_some();
                    if !self.note_failure(&e, retry_delay, installing_group_certificate) {
                        error!("order cert stopped, stub: {}", self);
                        return Ok(false);
                    }
                    if pending_path.as_ref().is_some_and(|path| path.is_file()) {
                        // Recheck validity when retrying a staged certificate after a long delay.
                        issued_cert = None;
                    }
                    match self
                        .wait_for_retry(retry_delay, installing_group_certificate)
                        .await?
                    {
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
            CertState::Renewing(expires)
                if *expires - chrono::Utc::now() > chrono::Duration::days(1) =>
            {
                MAX_EARLY_RETRY_SECS
            }
            _ => MAX_RETRY_SECS,
        }
    }

    async fn wait_for_retry(
        &self,
        retry_delay: Duration,
        installing_group_certificate: bool,
    ) -> Result<RetryWait> {
        let retry_at = tokio::time::Instant::now() + retry_delay;
        loop {
            let check_at = retry_at.min(tokio::time::Instant::now() + Duration::from_secs(60));
            let restarted = tokio::time::timeout_at(check_at, self.inner.restart.notified())
                .await
                .is_ok();
            match self.refresh_cert()? {
                CertCheck::Manual => return Ok(RetryWait::Superseded),
                CertCheck::Current if !installing_group_certificate => {
                    return Ok(RetryWait::Superseded);
                }
                _ => {}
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

/// One certificate name and the identity directory it is installed in.
#[derive(Clone, Debug)]
pub struct AcmeHostMember {
    pub host: String,
    pub identity: Option<String>,
}

impl AcmeHostMember {
    pub fn new(host: impl Into<String>, identity: Option<String>) -> Self {
        Self {
            host: host.into(),
            identity,
        }
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// One ACME certificate: one order and one CSR for all of its members.
#[derive(Clone, Debug)]
pub struct AcmeItem {
    members: Vec<AcmeHostMember>,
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
            members: vec![AcmeHostMember::new(domain, None)],
            identity_manager: None,
            challenge_type,
            data,
        }
    }

    /// `members` share one certificate. The first non-wildcard member is the
    /// primary: the CSR common name and the work directory name.
    pub fn new_group(
        members: Vec<AcmeHostMember>,
        challenge_type: ChallengeType,
        data: Option<serde_json::Value>,
        identity_manager: Option<AcmeIdentityConfig>,
    ) -> Result<Self> {
        if members.is_empty() {
            return Err(anyhow::anyhow!("acme certificate group is empty"));
        }
        let mut seen = std::collections::HashSet::new();
        let mut unique = Vec::with_capacity(members.len());
        for member in members {
            let host = member.host.trim().trim_end_matches('.');
            if host.is_empty() {
                return Err(anyhow::anyhow!("acme host cannot be empty"));
            }
            if !seen.insert(normalize_domain(host)) {
                return Err(anyhow::anyhow!(
                    "acme certificate group lists {} twice",
                    host
                ));
            }
            unique.push(AcmeHostMember::new(host, member.identity));
        }
        Ok(Self {
            members: unique,
            identity_manager,
            challenge_type,
            data,
        })
    }

    pub fn with_identity(
        mut self,
        identity: Option<String>,
        identity_manager: Option<AcmeIdentityConfig>,
    ) -> Self {
        if let Some(member) = self.members.first_mut() {
            member.identity = identity;
        }
        self.identity_manager = identity_manager;
        self
    }

    pub fn members(&self) -> &[AcmeHostMember] {
        &self.members
    }

    /// The non-wildcard member, or the first one if every name is a wildcard.
    pub fn primary(&self) -> &AcmeHostMember {
        self.members
            .iter()
            .find(|member| !member.host.starts_with("*."))
            .unwrap_or(&self.members[0])
    }

    /// All names with the primary first.
    pub fn domains(&self) -> Vec<String> {
        let primary = normalize_domain(&self.primary().host);
        let mut domains = Vec::with_capacity(self.members.len());
        domains.push(self.primary().host.clone());
        for member in &self.members {
            if normalize_domain(&member.host) != primary {
                domains.push(member.host.clone());
            }
        }
        domains
    }

    pub fn contains_host(&self, host: &str) -> bool {
        let host = normalize_domain(host);
        self.members
            .iter()
            .any(|member| normalize_domain(&member.host) == host)
    }

    pub fn overlaps(&self, other: &AcmeItem) -> bool {
        self.members
            .iter()
            .any(|member| other.contains_host(&member.host))
    }

    /// Compare group members and challenge settings. The manager resolves identity roots.
    pub fn same_group(&self, other: &AcmeItem) -> bool {
        self.challenge_type == other.challenge_type
            && self.data == other.data
            && self.members.len() == other.members.len()
            && self.members.iter().all(|member| {
                other.contains_host(&member.host)
                    && other.identity_for(&member.host)
                        == self.identity_for(&member.host)
            })
    }

    /// The identity directory of `host`; a member without one uses its own name.
    pub fn identity_for<'a>(&'a self, host: &'a str) -> &'a str {
        match self
            .members
            .iter()
            .find(|member| normalize_domain(&member.host) == normalize_domain(host))
        {
            Some(member) => member.identity.as_deref().unwrap_or(member.host.as_str()),
            None => host,
        }
    }

    pub fn identity(&self) -> &str {
        self.identity_for(self.primary().host.as_str())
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
        let primary = item.primary().host.clone();
        let work_dir = buckyos_kit::path_join(
            &self.config.keystore_path,
            &sanitize_path_component(&primary),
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
        for existing in certs.values() {
            if !existing.inner.acme_item.overlaps(&item) {
                continue;
            }
            // An explicit path and the inherited default can resolve to the same root.
            if existing.inner.identity_roots == identity_roots
                && existing.inner.acme_item.same_group(&item)
            {
                return Ok(());
            }
            return Err(anyhow::anyhow!(
                "acme host {} is already part of another certificate: {:?}",
                item.primary().host,
                existing.inner.acme_item.domains()
            ));
        }
        let cert_stub = CertStub::new(
            item,
            work_dir,
            identity_roots,
            self.acme_client.clone(),
            responder,
            self.config.renew_before_expiry,
        );
        certs.insert(primary, cert_stub.clone());
        cert_stub.load_cert();
        Ok(())
    }

    /// A stub owning exactly this name (authz identifiers are group members).
    fn get_cert_stub_by_member(&self, host: &str) -> Option<CertStub> {
        self.certs
            .read()
            .unwrap()
            .values()
            .find(|stub| stub.inner.acme_item.contains_host(host))
            .cloned()
    }

    pub fn get_cert_by_host(&self, host: &str) -> Option<CertStub> {
        let certs = self.certs.read().unwrap();
        let host = normalize_domain(host);
        let members = || {
            certs.values().flat_map(|stub| {
                stub.inner
                    .acme_item
                    .members()
                    .iter()
                    .map(move |member| (stub, member))
            })
        };
        let (stub, member) = members()
            .find(|(_, member)| normalize_domain(&member.host) == host)
            .or_else(|| members().find(|(_, member)| wildcard_covers(&host, &member.host)))?;
        info!("find tls config for host: {} ==> {}", host, member.host);
        let mut selected = stub.clone();
        selected.selected_member = normalize_domain(&member.host);
        Some(selected)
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
    ) -> anyhow::Result<(&'a Challenge, Option<DnsProviderRef>)> {
        for challenge in challenges {
            let Some(cert_stub) = self.get_cert_stub_by_member(&challenge.domain) else {
                continue;
            };

            match challenge.data {
                ChallengeData::TlsAlpn01 { ref cert } => {
                    if cert_stub.inner.acme_item.challenge_type == ChallengeType::TlsAlpn01 {
                        let mut challenge_certs = self.challenge_certs.lock().unwrap();
                        challenge_certs.insert(challenge.domain.clone(), cert.clone());
                        return Ok((challenge, None));
                    } else {
                        continue;
                    }
                }
                ChallengeData::Dns01 {
                    token: _,
                    ref key_hash,
                } => {
                    if cert_stub.inner.acme_item.challenge_type == ChallengeType::Dns01 {
                        let provider = self.get_dns_provider_for_cert(&cert_stub)?;
                        provider
                            .call(
                                "add_challenge".to_string(),
                                dns_challenge_name(&challenge.domain),
                                key_hash.clone(),
                            )
                            .await?;
                        return Ok((challenge, Some(provider)));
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
                        return Ok((challenge, None));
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

    pub(crate) fn revert_challenge(&self, challenge: &Challenge) {
        match challenge.data {
            ChallengeData::TlsAlpn01 { cert: _ } => {
                let mut challenge_certs = self.challenge_certs.lock().unwrap();
                challenge_certs.remove(&challenge.domain);
            }
            // DNS cleanup belongs to the responder, which outlives this manager.
            ChallengeData::Dns01 { .. } => {}
            ChallengeData::Http01 {
                ref token,
                key_auth: _,
            } => {
                let mut http_challenges = self.http_challenges.lock().unwrap();
                http_challenges.remove(token);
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

    // Propagation can take minutes. Keep only the factory and its configuration
    // across that wait so a reload can cancel the old manager immediately.
    pub(crate) fn dns_propagation(
        &self,
        host: &str,
    ) -> Option<(DnsProviderFactoryRef, Option<Value>)> {
        let stub = self.get_cert_stub_by_member(host)?;
        let provider = stub
            .inner
            .acme_item
            .data
            .as_ref()?
            .get("dns_provider")?
            .as_str()?;
        let factory = self
            .dns_provider_factories
            .read()
            .unwrap()
            .get(provider)?
            .clone();
        let params = self
            .config
            .dns_providers
            .as_ref()
            .and_then(|configs| configs.get(provider))
            .filter(|params| !params.is_null())
            .cloned();
        Some((factory, params))
    }

    /// Orders the certificate of a host again now; false when it is not managed here.
    /// Any member of a certificate restarts the whole group.
    pub fn restart_cert(&self, host: &str) -> bool {
        let stub = self
            .certs
            .read()
            .unwrap()
            .values()
            .find(|stub| stub.inner.acme_item.contains_host(host))
            .cloned();
        match stub {
            Some(stub) => {
                info!("restart cert order, stub: {}", stub);
                stub.restart();
                true
            }
            None => false,
        }
    }

    /// Every managed host, sorted by name, with its own certificate availability.
    pub fn cert_statuses(&self) -> Vec<AcmeCertStatus> {
        let certs = self
            .certs
            .read()
            .unwrap()
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let mut statuses = certs
            .iter()
            .flat_map(|stub| {
                stub.inner
                    .acme_item
                    .members()
                    .iter()
                    .map(|member| stub.status_for(member))
            })
            .collect::<Vec<_>>();
        statuses.sort_by(|a, b| a.host.cmp(&b.host));
        statuses
    }
}

/// `*.example.com` covers `a.example.com`, one label only.
fn wildcard_covers(host: &str, pattern: &str) -> bool {
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return false;
    };
    let host = normalize_domain(host);
    let suffix = normalize_domain(suffix);
    host.len() > suffix.len() + 1
        && host.ends_with(&suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        && !host[..host.len() - suffix.len() - 1].contains('.')
}

/// `<domain>` and `*.<domain>` share one challenge name.
pub(crate) fn dns_challenge_name(domain: &str) -> String {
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
