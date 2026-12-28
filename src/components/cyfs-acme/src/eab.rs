//! RFC 8555 section 7.3.4. Only the credential path is part of gateway configuration.
use crate::AcmeAccount;
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD as B64},
};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::NamedTempFile;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EabConfig {
    pub credential_path: PathBuf,
}

// Accept the JSON returned by Google Public CA. Never serialize or log the secret.
#[derive(Deserialize)]
struct Credentials {
    #[serde(rename = "keyId", alias = "kid")]
    kid: String,
    #[serde(rename = "b64MacKey", alias = "hmac_key")]
    mac_key: String,
}

pub(crate) struct EabRegistration {
    credentials: PathBuf,
    account_path: PathBuf,
    lookup_existing: AtomicBool,
}

impl EabRegistration {
    pub(crate) fn open(
        config: &EabConfig,
        directory: &str,
        keystore: &Path,
        email: Option<&str>,
    ) -> Result<(AcmeAccount, Self)> {
        let url = reqwest::Url::parse(directory)?;
        ensure!(
            url.scheme() == "https" || (cfg!(test) && url.host_str() == Some("127.0.0.1")),
            "ACME EAB requires an HTTPS directory"
        );
        ensure!(
            !config.credential_path.as_os_str().is_empty(),
            "empty EAB credential path"
        );
        let id = Sha256::digest(directory.as_bytes());
        let path = keystore.join(format!("acme_eab_{id:x}.json"));
        let mut lookup_existing = true;
        if !path.try_exists()? {
            // Persist the key before using the one-time secret. Racing managers must
            // agree on a key even if they both observe a missing account.
            let account = AcmeAccount::new(email.unwrap_or_default().to_owned());
            let tmp = Self::stage(&path, &account, None)?;
            match tmp.persist_noclobber(&path) {
                Ok(_) => lookup_existing = false,
                Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.error.into()),
            }
        }
        let account: AcmeAccount =
            serde_json::from_reader(std::fs::File::open(&path)?).context("read EAB account")?;
        ensure!(
            email.is_none_or(|email| email == account.email()),
            "ACME email differs from the stored EAB account"
        );
        Ok((
            account,
            Self {
                credentials: config.credential_path.clone(),
                account_path: path,
                lookup_existing: AtomicBool::new(lookup_existing),
            },
        ))
    }

    fn stage(path: &Path, account: &AcmeAccount, kid: Option<&str>) -> Result<NamedTempFile> {
        let mut file = NamedTempFile::new_in(path.parent().unwrap())?;
        let mut record = serde_json::to_value(account)?;
        if let Some(kid) = kid {
            record["kid"] = json!(kid);
        }
        serde_json::to_writer(&mut file, &record)?;
        file.as_file().sync_all()?;
        Ok(file)
    }

    pub(crate) fn store(&self, account: &AcmeAccount, kid: &str) -> Result<()> {
        Self::stage(&self.account_path, account, Some(kid))?.persist(&self.account_path)?;
        Ok(())
    }

    // A CA may have accepted the last request even if its response was lost.
    pub(crate) fn should_lookup(&self) -> bool {
        self.lookup_existing.swap(true, Ordering::Relaxed)
    }

    pub(crate) async fn binding(&self, url: &str, jwk: &Value) -> Result<Value> {
        let bytes = tokio::fs::read(&self.credentials)
            .await
            .context("read EAB credentials")?;
        let creds: Credentials = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid EAB credential JSON"))?;
        let secret = B64
            .decode(&creds.mac_key)
            .or_else(|_| URL_SAFE.decode(&creds.mac_key))
            .map_err(|_| anyhow::anyhow!("invalid base64url EAB MAC key"))?;
        ensure!(
            !creds.kid.trim().is_empty() && !secret.is_empty(),
            "empty EAB credentials"
        );
        let protected = B64.encode(serde_json::to_vec(&json!({
            "alg": "HS256", "kid": creds.kid, "url": url
        }))?);
        let payload = B64.encode(serde_json::to_vec(jwk)?);
        let key = PKey::hmac(&secret)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        signer.update(format!("{protected}.{payload}").as_bytes())?;
        Ok(json!({
            "protected": protected,
            "payload": payload,
            "signature": B64.encode(signer.sign_to_vec()?)
        }))
    }
}
