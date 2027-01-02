//! Local ACME fixture: accepts orders and signs their CSRs without contacting a CA.
use base64::Engine;
use openssl::asn1::Asn1Time;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::{X509, X509Req};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::{JoinHandle, JoinSet};

#[derive(Default)]
pub(crate) struct MockAcmeState {
    pub account_requests: Mutex<Vec<Value>>,
    pub account_exists: AtomicBool,
    pub lose_registration_response: AtomicBool,
    pub orders: AtomicUsize,
    pub fail_orders: AtomicBool,
    pub refuse_orders: AtomicBool,
    /// One dns-01 authorization per identifier, validated through `validation_gate`.
    pub dns_challenges: AtomicBool,
    /// Finalizing answers `processing`; the order turns valid when asked for.
    pub issue_later: AtomicBool,
    /// Test a 24 h certificate with a 1 h allowance for clock skew.
    pub backdated_day: AtomicBool,
    validations: AtomicUsize,
    identifiers: Mutex<HashMap<String, String>>,
    validated: Mutex<HashSet<String>>,
    certificates: Mutex<HashMap<String, Vec<u8>>>,
}

pub(crate) struct MockAcme {
    pub url: String,
    pub state: Arc<MockAcmeState>,
    pub order_gate: Arc<Semaphore>,
    pub validation_gate: Arc<Semaphore>,
    handle: JoinHandle<()>,
}

impl MockAcme {
    pub async fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(MockAcmeState::default());
        let order_gate = Arc::new(Semaphore::new(0));
        let validation_gate = Arc::new(Semaphore::new(0));
        let handle = tokio::spawn({
            let url = url.clone();
            let state = state.clone();
            let order_gate = order_gate.clone();
            let validation_gate = validation_gate.clone();
            async move {
                let mut requests = JoinSet::new();
                loop {
                    tokio::select! {
                        connection = listener.accept() => {
                            let (stream, _) = connection.unwrap();
                            requests.spawn(serve(stream, url.clone(), state.clone(), order_gate.clone(), validation_gate.clone()));
                        }
                        Some(result) = requests.join_next() => { result.unwrap(); }
                    }
                }
            }
        });
        Self {
            url,
            state,
            order_gate,
            validation_gate,
            handle,
        }
    }

    pub fn orders(&self) -> usize {
        self.state.orders.load(Ordering::SeqCst)
    }

    pub fn validations(&self) -> usize {
        self.state.validations.load(Ordering::SeqCst)
    }

    /// Validations the client has asked for and that were not let through yet.
    pub fn validations_waiting(&self) -> usize {
        self.validations() - self.state.validated.lock().unwrap().len()
    }
}

impl Drop for MockAcme {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn serve(
    stream: TcpStream,
    url: String,
    state: Arc<MockAcmeState>,
    gate: Arc<Semaphore>,
    validation_gate: Arc<Semaphore>,
) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    if stream.read_line(&mut line).await.unwrap() == 0 {
        return;
    }
    let path = line.split_whitespace().nth(1).unwrap().to_string();
    let mut content_length = 0;
    loop {
        line.clear();
        if stream.read_line(&mut line).await.unwrap() == 0 {
            return;
        }
        if line == "\r\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap();
            }
        }
    }
    let mut body = vec![0; content_length];
    stream.read_exact(&mut body).await.unwrap();
    let payload = if body.is_empty() {
        Value::Null
    } else {
        let jws: Value = serde_json::from_slice(&body).unwrap();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jws["payload"].as_str().unwrap())
            .unwrap();
        if decoded.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&decoded).unwrap()
        }
    };

    let mut status = "200 OK";
    let mut location = format!("{url}/account/1");
    let body = match path.as_str() {
        "/directory" => json!({
            "newNonce": format!("{url}/nonce"),
            "newAccount": format!("{url}/account"),
            "newOrder": format!("{url}/order"),
            "revokeCert": format!("{url}/revoke")
        })
        .to_string()
        .into_bytes(),
        "/nonce" => Vec::new(),
        "/account" => {
            let request = serde_json::from_slice(&body).unwrap();
            state.account_requests.lock().unwrap().push(request);
            if payload["onlyReturnExisting"] == true && !state.account_exists.load(Ordering::SeqCst)
            {
                status = "400 Bad Request";
                json!({"type": "urn:ietf:params:acme:error:accountDoesNotExist"})
            } else {
                state.account_exists.store(true, Ordering::SeqCst);
                if state
                    .lose_registration_response
                    .swap(false, Ordering::SeqCst)
                {
                    status = "503 Service Unavailable";
                    json!({"type": "about:blank"})
                } else {
                    json!({"status": "valid"})
                }
            }
            .to_string()
            .into_bytes()
        }
        "/order" => {
            let id = state.orders.fetch_add(1, Ordering::SeqCst) + 1;
            location = format!("{url}/orders/{id}");
            gate.acquire().await.unwrap().forget();
            if state.fail_orders.load(Ordering::SeqCst) {
                status = "429 Too Many Requests";
                json!({"type": "urn:ietf:params:acme:error:rateLimited", "detail": "test issuance limit"})
                    .to_string().into_bytes()
            } else if state.refuse_orders.load(Ordering::SeqCst) {
                status = "403 Forbidden";
                json!({"type": "urn:ietf:params:acme:error:rejectedIdentifier", "detail": "test refusal"})
                    .to_string().into_bytes()
            } else {
                let mut authorizations = Vec::new();
                if state.dns_challenges.load(Ordering::SeqCst) {
                    for (index, identifier) in
                        payload["identifiers"].as_array().unwrap().iter().enumerate()
                    {
                        let auth_id = format!("{id}-{index}");
                        state.identifiers.lock().unwrap().insert(
                            auth_id.clone(),
                            identifier["value"].as_str().unwrap().to_string(),
                        );
                        authorizations.push(format!("{url}/authz/{auth_id}"));
                    }
                }
                json!({
                    "status": "ready", "expires": "2099-01-01T00:00:00Z",
                    "identifiers": payload["identifiers"], "authorizations": authorizations,
                    "finalize": format!("{url}/finalize/{id}")
                })
                .to_string()
                .into_bytes()
            }
        }
        _ if path.starts_with("/authz/") => {
            let id = path.trim_start_matches("/authz/");
            let name = state.identifiers.lock().unwrap()[id].clone();
            let wildcard_domain = name.strip_prefix("*.");
            let status = if state.validated.lock().unwrap().contains(id) {
                "valid"
            } else {
                "pending"
            };
            json!({
                "identifier": {"type": "dns", "value": wildcard_domain.unwrap_or(&name)},
                "wildcard": wildcard_domain.is_some(),
                "status": status, "expires": "2099-01-01T00:00:00Z",
                "challenges": [{
                    "type": "dns-01", "url": format!("{url}/challenge/{id}"),
                    "status": "pending", "token": format!("token-{id}")
                }]
            })
            .to_string()
            .into_bytes()
        }
        _ if path.starts_with("/challenge/") => {
            state.validations.fetch_add(1, Ordering::SeqCst);
            validation_gate.acquire().await.unwrap().forget();
            state
                .validated
                .lock()
                .unwrap()
                .insert(path.trim_start_matches("/challenge/").to_string());
            b"{}".to_vec()
        }
        _ if path.starts_with("/finalize/") => {
            let id = path.trim_start_matches("/finalize/");
            let csr = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload["csr"].as_str().unwrap())
                .unwrap();
            let cert = sign_csr(&csr, state.backdated_day.load(Ordering::SeqCst));
            state
                .certificates
                .lock()
                .unwrap()
                .insert(id.to_string(), cert);
            if state.issue_later.load(Ordering::SeqCst) {
                json!({"status": "processing"}).to_string().into_bytes()
            } else {
                json!({"status": "valid", "certificate": format!("{url}/cert/{id}")})
                    .to_string()
                    .into_bytes()
            }
        }
        _ if path.starts_with("/orders/") => {
            let id = path.trim_start_matches("/orders/");
            json!({"status": "valid", "certificate": format!("{url}/cert/{id}")})
                .to_string()
                .into_bytes()
        }
        _ if path.starts_with("/cert/") => state
            .certificates
            .lock()
            .unwrap()
            .get(path.trim_start_matches("/cert/"))
            .unwrap()
            .clone(),
        _ => panic!("unexpected mock ACME request: {path}"),
    };
    let retry_after = if status.starts_with("429") {
        "Retry-After: 3600\r\n"
    } else {
        ""
    };
    let headers = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nReplay-Nonce: test-nonce\r\nLocation: {location}\r\n{retry_after}Connection: close\r\n\r\n",
        body.len()
    );
    stream
        .get_mut()
        .write_all(headers.as_bytes())
        .await
        .unwrap();
    stream.get_mut().write_all(&body).await.unwrap();
}

fn sign_csr(csr: &[u8], backdated_day: bool) -> Vec<u8> {
    let csr = X509Req::from_der(csr).unwrap();
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(csr.subject_name()).unwrap();
    cert.set_issuer_name(csr.subject_name()).unwrap();
    cert.set_pubkey(&csr.public_key().unwrap()).unwrap();
    let (start, end) = if backdated_day {
        let now = chrono::Utc::now().timestamp();
        (
            Asn1Time::from_unix(now - 3600),
            Asn1Time::from_unix(now + 86_400),
        )
    } else {
        (Asn1Time::days_from_now(0), Asn1Time::days_from_now(90))
    };
    cert.set_not_before(&start.unwrap()).unwrap();
    cert.set_not_after(&end.unwrap()).unwrap();
    for extension in csr.extensions().unwrap() {
        cert.append_extension(extension).unwrap();
    }
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    cert.build().to_pem().unwrap()
}
