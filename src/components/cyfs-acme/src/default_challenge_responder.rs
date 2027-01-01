use crate::cert_mgr::dns_challenge_name;
use crate::{AcmeCertManager, AcmeChallengeResponder, Challenge, ChallengeData, DnsProviderRef};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

pub(crate) struct DefaultChallengeResponder {
    cert_mgr: Weak<AcmeCertManager>,
    // Order sessions keep the responder alive when a reload drops the manager.
    // Retain exactly the provider which published each TXT value until rollback.
    dns_challenges: Mutex<HashMap<(String, String), DnsProviderRef>>,
}

impl DefaultChallengeResponder {
    pub fn new(cert_mgr: Arc<AcmeCertManager>) -> DefaultChallengeResponder {
        DefaultChallengeResponder {
            cert_mgr: Arc::downgrade(&cert_mgr),
            dns_challenges: Mutex::new(HashMap::new()),
        }
    }

    fn manager(&self) -> anyhow::Result<Arc<AcmeCertManager>> {
        self.cert_mgr
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("cert_mgr is gone"))
    }
}

#[async_trait::async_trait]
impl AcmeChallengeResponder for DefaultChallengeResponder {
    async fn respond_challenge<'a>(
        &self,
        challenges: &'a [Challenge],
    ) -> anyhow::Result<&'a Challenge> {
        let (challenge, provider) = self.manager()?.respond_challenge(challenges).await?;
        if let (ChallengeData::Dns01 { key_hash, .. }, Some(provider)) = (&challenge.data, provider)
        {
            self.dns_challenges
                .lock()
                .unwrap()
                .insert((challenge.domain.clone(), key_hash.clone()), provider);
        }
        Ok(challenge)
    }

    async fn wait_propagation(&self, challenge: &Challenge) -> anyhow::Result<()> {
        let ChallengeData::Dns01 { key_hash, .. } = &challenge.data else {
            return Ok(());
        };
        let Some((factory, params)) = self.manager()?.dns_propagation(&challenge.domain) else {
            return Ok(());
        };
        let domain = dns_challenge_name(&challenge.domain);
        match params {
            Some(params) => {
                factory
                    .wait_configured_propagation(&domain, key_hash, &params)
                    .await
            }
            None => factory.wait_propagation(&domain, key_hash).await,
        }
    }

    fn revert_challenge(&self, challenge: &Challenge) {
        if let ChallengeData::Dns01 { key_hash, .. } = &challenge.data {
            let key = (challenge.domain.clone(), key_hash.clone());
            let Some(provider) = self.dns_challenges.lock().unwrap().remove(&key) else {
                return;
            };
            let domain = dns_challenge_name(&key.0);
            tokio::spawn(async move {
                if let Err(e) = provider
                    .call("del_challenge".to_string(), domain, key.1)
                    .await
                {
                    error!("revert DNS challenge failed: {}", e);
                }
            });
        } else if let Some(cert_mgr) = self.cert_mgr.upgrade() {
            cert_mgr.revert_challenge(challenge);
        }
    }
}
