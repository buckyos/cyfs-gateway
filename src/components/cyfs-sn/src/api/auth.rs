use super::common::{
    build_profile_response, normalize_evm_address, normalize_username, now_secs, ok_response,
    parse_params, require_account_username, ActiveCodeReq, IntoRpcResult, LoginReq, NameReq,
    OwnerLoginReq, RefreshReq, RegisterReq, RpcCallResult,
};
use super::errors::{bns_proxy_error, parse_error, reason_error, SnApiErrorCode};
use crate::sn_auth_manager::{hash_password, verify_password, PASSWORD_ALGO};
use crate::sn_bns_proxy::SnBnsProxyRegisterParams;
use crate::{RegisterUserWithRelayAllocationReq, RegistrationRelayAllocation, SNServer};
use ::kRPC::{RPCErrors, RPCRequest, RPCResponse};
use cyfs_gateway_api::{
    SnAuthRefreshResp, SnAuthSessionResp, SnBnsProxyTxOutcome, SnCheckUsernameReason,
    SnCheckUsernameResp, SnSuccessResp,
};
use log::{info, warn};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::IpAddr;

async fn build_auth_success_response(
    server: &SNServer,
    req: &RPCRequest,
    username: &str,
    need_bind_owner_key: bool,
    bns: Option<SnBnsProxyTxOutcome>,
) -> RpcCallResult<RPCResponse> {
    let access_token = server.auth().issue_access_session(username)?;
    let refresh_token = server.auth().issue_refresh_session(username)?;
    server
        .auth_db()
        .create_account_session(
            access_token.session_id.as_str(),
            username,
            access_token.token_aud.as_str(),
            access_token.issued_at,
            access_token.expires_at,
        )
        .await
        .into_rpc()?;
    server
        .auth_db()
        .create_account_session(
            refresh_token.session_id.as_str(),
            username,
            refresh_token.token_aud.as_str(),
            refresh_token.issued_at,
            refresh_token.expires_at,
        )
        .await
        .into_rpc()?;
    ok_response(
        req,
        SnAuthSessionResp {
            code: 0,
            access_token: access_token.token,
            refresh_token: refresh_token.token,
            need_bind_owner_key,
            bns,
        },
    )
}

pub(crate) fn default_owner_config(username: &str) -> Value {
    // NameState.registered_at is authoritative. Keep this payload stable so a
    // request_id replay produces the same idempotency hash.
    json!({
        "name": username,
        "created_by": "cyfs-sn",
    })
}

fn owner_did_from_config(owner_config: Option<&Value>) -> Option<String> {
    let id = owner_config?.get("id")?.as_str()?.trim();
    (!id.is_empty()).then(|| id.to_owned())
}

pub(crate) async fn handle_auth(
    server: &SNServer,
    req: RPCRequest,
    source_ip: Option<IpAddr>,
) -> RpcCallResult<RPCResponse> {
    match req.method.as_str() {
        "check_username" => {
            let params: NameReq = parse_params(&req)?;
            let username = params.name.trim().to_lowercase();
            let (valid, reason, message) =
                if let Err(message) = SNServer::validate_registration_username(username.as_str()) {
                    (false, SnCheckUsernameReason::InvalidUsername, message)
                } else {
                    let exists = server
                        .auth_db()
                        .is_user_exist(username.as_str())
                        .await
                        .into_rpc()?;
                    if exists {
                        (
                            false,
                            SnCheckUsernameReason::AlreadyExists,
                            format!("username {} already exists", username),
                        )
                    } else {
                        (true, SnCheckUsernameReason::Ok, String::new())
                    }
                };

            ok_response(
                &req,
                SnCheckUsernameResp {
                    valid,
                    reason,
                    message,
                    normalized_name: username,
                },
            )
        }
        "check_active_code" => {
            let params: ActiveCodeReq = parse_params(&req)?;
            let proxy_req = RPCRequest {
                params: json!({ "active_code": params.active_code }),
                ..req
            };
            server.check_active_code(proxy_req).await
        }
        "register" => {
            let params: RegisterReq = parse_params(&req)?;
            let username = normalize_username(params.name.as_str())?;
            SNServer::validate_registration_username(username.as_str())
                .map_err(|message| parse_error(SnApiErrorCode::InvalidUsername, message))?;
            let email = crate::canonical_email(params.email.as_str())
                .map_err(|error| parse_error(SnApiErrorCode::InvalidEmail, error.msg()))?;
            let request_id = params
                .request_id
                .clone()
                .unwrap_or_else(|| format!("sn:register:{}", username));
            info!(
                "sn auth register started: username={} request_id={} bns_enabled={} asset_owner_supplied={} initial_documents_empty={}",
                username,
                request_id,
                true,
                params.asset_owner.is_some(),
                params
                    .initial_documents
                    .as_ref()
                    .map_or(true, |documents| documents.is_empty())
            );
            // 锁覆盖预查、可选 BNS bootstrap 和本地事务。username 锁阻止
            // 同名不同邮箱共享默认 request_id 时并发进入链上调用；email 锁
            // 阻止不同用户名竞争同一邮箱。持久化幂等 store 仍是跨入口兜底。
            let _username_locker = async_named_locker::Locker::get_locker(format!(
                "sn_auth_register_username_{}",
                username
            ))
            .await;
            let _email_locker =
                async_named_locker::Locker::get_locker(format!("sn_auth_register_email_{}", email))
                    .await;
            // 用户名占用只看 `users`：注册原子写入 `users + user_auth`，
            // 不存在 orphan auth/user 状态，无需再预查 `get_auth`。
            if server
                .auth_db()
                .is_user_exist(username.as_str())
                .await
                .into_rpc()?
            {
                return Err(parse_error(
                    SnApiErrorCode::UsernameAlreadyExists,
                    format!("username {} already exists", username),
                ));
            }
            if server
                .auth_db()
                .get_user_by_email(email.as_str())
                .await
                .into_rpc()?
                .is_some()
            {
                return Err(parse_error(
                    SnApiErrorCode::EmailAlreadyBound,
                    "email is already bound to another account",
                ));
            }
            if !server
                .auth_db()
                .check_active_code(params.active_code.as_str())
                .await
                .into_rpc()?
            {
                return Err(parse_error(
                    SnApiErrorCode::InvalidActiveCode,
                    "register failed, invalid activation code",
                ));
            }
            info!(
                "sn auth register prechecks passed: username={} request_id={}",
                username, request_id
            );
            let (password_hash, password_salt) = hash_password(params.pwd_hash.as_str())?;
            let need_bind_owner_key = false;
            // BNS bootstrap 在本地建号之前执行：失败则不创建本地用户，避免
            // 本地账号与 BNS name 不一致（同 request_id 重试幂等）。
            let bns_info = {
                let proxy = server.bns_proxy().ok_or_else(|| {
                    reason_error(
                        SnApiErrorCode::BnsProxyUnavailable,
                        "BNS proxy is not configured",
                    )
                })?;
                let asset_owner = match params.asset_owner.as_deref() {
                    Some(value) => normalize_evm_address(value, "asset_owner")?,
                    None if proxy.require_user_asset_owner() => {
                        return Err(parse_error(
                            SnApiErrorCode::InvalidParams,
                            "asset_owner is required: upload the user's owner EVM address",
                        ));
                    }
                    // devtest 回落：使用该用户绑定 controller 的地址。
                    None => proxy
                        .default_asset_owner_for_user(username.as_str())
                        .await
                        .map_err(bns_proxy_error)?,
                };
                info!(
                    "sn auth register submitting BNS registerName: username={} request_id={}",
                    username, request_id
                );
                let outcome = proxy
                    .register_bootstrap_and_wait(SnBnsProxyRegisterParams {
                        request_id: request_id.clone(),
                        name: username.clone(),
                        asset_owner,
                        owner_config: params
                            .owner_config
                            .clone()
                            .unwrap_or_else(|| default_owner_config(username.as_str())),
                        initial_documents: params.initial_documents.clone().unwrap_or_default(),
                    })
                    .await
                    .map_err(bns_proxy_error)?;
                server.invalidate_bns_name_dns_cache(username.as_str());
                info!(
                    "sn auth register BNS bootstrap confirmed: username={} request_id={} tx_hash={} reused={}",
                    username,
                    request_id,
                    outcome.tx_hash.as_deref().unwrap_or("-"),
                    outcome.reused
                );
                Some(outcome)
            };
            let registration = server
                .auth_db()
                .register_user_with_relay_allocation(RegisterUserWithRelayAllocationReq {
                    active_code: params.active_code,
                    username: username.clone(),
                    owner_did: owner_did_from_config(params.owner_config.as_ref()),
                    email,
                    password_hash,
                    password_salt,
                    password_algo: PASSWORD_ALGO.to_string(),
                    preferred_region: params.region,
                    source_ip,
                    source_version: None,
                })
                .await
                .map_err(map_register_error)?;
            if !registration.registered {
                return Err(parse_error(
                    SnApiErrorCode::InvalidActiveCode,
                    "register failed, invalid activation code",
                ));
            }
            info!(
                "sn auth register local account created: username={} request_id={}",
                username, request_id
            );
            match registration.relay {
                Some(RegistrationRelayAllocation::Assigned { assignment }) => info!(
                    "sn auth register relay assigned: username={} request_id={} relay_id={} generation={}",
                    username, request_id, assignment.relay_id, assignment.generation
                ),
                Some(RegistrationRelayAllocation::Pending {
                    error_code,
                    message,
                }) => warn!(
                    "sn auth register relay assignment pending: username={} request_id={} error_code={:?} error={}",
                    username,
                    request_id,
                    error_code,
                    message
                ),
                None => {}
            }
            let response = build_auth_success_response(
                server,
                &req,
                username.as_str(),
                need_bind_owner_key,
                bns_info,
            )
            .await?;
            info!(
                "sn auth register completed: username={} request_id={} need_bind_owner_key={}",
                username, request_id, need_bind_owner_key
            );
            Ok(response)
        }
        "login" => {
            let params: LoginReq = parse_params(&req)?;
            let username = normalize_username(params.name.as_str())?;
            let auth = server
                .auth_db()
                .get_auth(username.as_str())
                .await
                .into_rpc()?
                .ok_or_else(|| {
                    parse_error(SnApiErrorCode::UserAuthNotFound, "user auth not found")
                })?;
            let user = server
                .auth_db()
                .get_user_info(username.as_str())
                .await
                .into_rpc()?
                .ok_or_else(|| {
                    parse_error(SnApiErrorCode::UserNotActivated, "user not activated")
                })?;
            if !matches!(user.state, crate::UserState::Active) {
                return Err(parse_error(
                    SnApiErrorCode::UserNotActivated,
                    "user is not active",
                ));
            }
            if !verify_password(params.pwd_hash.as_str(), &auth)? {
                return Err(parse_error(
                    SnApiErrorCode::InvalidPassword,
                    "invalid password",
                ));
            }
            server
                .auth_db()
                .update_last_login(username.as_str(), now_secs())
                .await
                .into_rpc()?;
            build_auth_success_response(server, &req, username.as_str(), false, None).await
        }
        "owner_login" => {
            let params: OwnerLoginReq = parse_params(&req)?;
            let username = normalize_username(params.name.as_str())?;
            let proxy = server.bns_proxy().ok_or_else(|| {
                reason_error(
                    SnApiErrorCode::BnsProxyUnavailable,
                    "BNS proxy is not configured",
                )
            })?;
            let claims = proxy
                .verify_owner_login(username.as_str(), params.owner_authorization.as_str())
                .await
                .map_err(bns_proxy_error)?;
            let new_pwd_hash =
                owner_login_new_pwd_hash(claims.pwd_hash_sha256.as_deref(), params.pwd_hash)?;
            let now = now_secs();
            if !server.consume_owner_login_jti(claims.jti.as_str(), claims.exp, now) {
                return Err(reason_error(
                    SnApiErrorCode::OwnerAuthorizationFailed,
                    "owner authorization has already been used",
                ));
            }
            let _credential_locker =
                async_named_locker::Locker::get_locker(format!("sn_auth_credential_{}", username))
                    .await;
            let auth = server
                .auth_db()
                .get_auth(username.as_str())
                .await
                .into_rpc()?
                .ok_or_else(|| {
                    parse_error(SnApiErrorCode::UserAuthNotFound, "user auth not found")
                })?;
            let user = server
                .auth_db()
                .get_user_info(username.as_str())
                .await
                .into_rpc()?
                .ok_or_else(|| {
                    parse_error(SnApiErrorCode::UserNotActivated, "user not activated")
                })?;
            if !matches!(user.state, crate::UserState::Active) {
                return Err(parse_error(
                    SnApiErrorCode::UserNotActivated,
                    "user is not active",
                ));
            }
            if let Some(pwd_hash) = new_pwd_hash {
                if !verify_password(pwd_hash.as_str(), &auth).unwrap_or(false) {
                    let (password_hash, password_salt) = hash_password(pwd_hash.as_str())?;
                    server
                        .auth_db()
                        .update_password_credential(
                            username.as_str(),
                            password_hash.as_str(),
                            password_salt.as_str(),
                            PASSWORD_ALGO,
                        )
                        .await
                        .into_rpc()?;
                    let revoked = server
                        .auth_db()
                        .revoke_user_sessions(username.as_str(), now)
                        .await
                        .into_rpc()?;
                    info!(
                        "sn auth owner_login reset password: username={} revoked_sessions={}",
                        username, revoked
                    );
                }
            }
            server
                .auth_db()
                .update_last_login(username.as_str(), now)
                .await
                .into_rpc()?;
            build_auth_success_response(server, &req, username.as_str(), false, None).await
        }
        "refresh" => {
            let params: RefreshReq = parse_params(&req)?;
            let refresh_session = server
                .auth()
                .verify_refresh_session(params.refresh_token.as_str())?;
            crate::sn_authority::validate_refresh_session(
                server,
                &refresh_session,
                params.refresh_token.as_str(),
            )
            .await?;
            let username = refresh_session
                .sub
                .ok_or_else(|| parse_error(SnApiErrorCode::InvalidToken, "subject is none"))?;
            let access_token = server.auth().issue_access_session(username.as_str())?;
            server
                .auth_db()
                .create_account_session(
                    access_token.session_id.as_str(),
                    username.as_str(),
                    access_token.token_aud.as_str(),
                    access_token.issued_at,
                    access_token.expires_at,
                )
                .await
                .into_rpc()?;
            ok_response(
                &req,
                SnAuthRefreshResp {
                    code: 0,
                    access_token: access_token.token,
                },
            )
        }
        "logout" => {
            if let Some(token) = req.token.as_deref() {
                if let Ok(session) = server.auth().verify_access_session(token) {
                    if let Some(session_id) = crate::sn_authority::session_id(&session, token) {
                        server
                            .auth_db()
                            .revoke_account_session(session_id.as_str(), now_secs())
                            .await
                            .into_rpc()?;
                    }
                }
            }
            if let Some(refresh_token) = req
                .params
                .get("refresh_token")
                .and_then(|value| value.as_str())
            {
                if let Ok(session) = server.auth().verify_refresh_session(refresh_token) {
                    if let Some(session_id) =
                        crate::sn_authority::session_id(&session, refresh_token)
                    {
                        server
                            .auth_db()
                            .revoke_account_session(session_id.as_str(), now_secs())
                            .await
                            .into_rpc()?;
                    }
                }
            }
            ok_response(&req, SnSuccessResp { code: 0 })
        }
        "me" => {
            let username = require_account_username(server, &req).await?;
            let user = server
                .auth_db()
                .get_user_info(username.as_str())
                .await
                .into_rpc()?
                .ok_or_else(|| parse_error(SnApiErrorCode::UserNotFound, "user not found"))?;
            ok_response(&req, build_profile_response(username.as_str(), &user))
        }
        _ => Err(RPCErrors::UnknownMethod(req.method)),
    }
}

fn owner_login_new_pwd_hash(
    signed_digest: Option<&str>,
    pwd_hash: Option<String>,
) -> RpcCallResult<Option<String>> {
    match (signed_digest, pwd_hash) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(parse_error(
            SnApiErrorCode::InvalidParams,
            "pwd_hash is not covered by the owner authorization",
        )),
        (Some(_), None) => Err(parse_error(
            SnApiErrorCode::InvalidParams,
            "pwd_hash is required by the owner authorization",
        )),
        (Some(signed_digest), Some(pwd_hash)) => {
            let digest = hex::encode(Sha256::digest(pwd_hash.as_bytes()));
            if !digest.eq_ignore_ascii_case(signed_digest.trim()) {
                return Err(reason_error(
                    SnApiErrorCode::OwnerAuthorizationFailed,
                    "pwd_hash does not match the owner authorization",
                ));
            }
            Ok(Some(pwd_hash))
        }
    }
}

fn map_register_error(error: crate::SnError) -> RPCErrors {
    if error.code() == crate::SnErrorCode::EmailAlreadyBound {
        parse_error(
            SnApiErrorCode::EmailAlreadyBound,
            "email is already bound to another account",
        )
    } else {
        reason_error(SnApiErrorCode::InternalError, error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{into_sn_err, sn_err, SnErrorCode};

    fn rpc_message(error: RPCErrors) -> String {
        match error {
            RPCErrors::ParseRequestError(message) | RPCErrors::ReasonError(message) => message,
            other => panic!("unexpected rpc error: {other:?}"),
        }
    }

    fn assert_no_source_location(message: &str) {
        for leaked in [".rs:", "at:[", "ErrorCode"] {
            assert!(!message.contains(leaked), "{leaked:?} leaked into {message:?}");
        }
    }

    #[test]
    fn register_error_text_has_no_source_location() {
        let email = map_register_error(sn_err!(
            SnErrorCode::EmailAlreadyBound,
            "email already bound: a@example.com"
        ));
        assert!(matches!(email, RPCErrors::ParseRequestError(_)));
        let email = rpc_message(email);
        assert!(email.starts_with("[SN:1029:email_already_bound]"), "{email}");
        assert_no_source_location(&email);

        let io: Result<(), std::io::Error> = Err(std::io::Error::other("disk gone"));
        let errors = [
            sn_err!(SnErrorCode::Conflict, "username already exists: alice"),
            sn_err!(SnErrorCode::DBError, "insert user failed"),
            io.map_err(into_sn_err!(SnErrorCode::DBError, "insert user failed"))
                .unwrap_err(),
        ];
        for error in errors {
            let mapped = map_register_error(error);
            assert!(matches!(mapped, RPCErrors::ReasonError(_)));
            let message = rpc_message(mapped);
            assert!(message.starts_with("[SN:"), "{message}");
            assert_no_source_location(&message);
        }
    }

    #[test]
    fn test_register_with_relay_uses_owner_config_id() {
        let config = json!({"name": "alice", "id": "did:web:alice.example"});
        assert_eq!(
            owner_did_from_config(Some(&config)).as_deref(),
            Some("did:web:alice.example")
        );
        assert_eq!(owner_did_from_config(None), None);
        let default_config = default_owner_config("alice");
        assert_eq!(owner_did_from_config(Some(&default_config)), None);
        assert_eq!(owner_did_from_config(Some(&json!({"id": 42}))), None);
        assert_eq!(owner_did_from_config(Some(&json!({"id": "  "}))), None);
    }

    #[test]
    fn default_owner_config_is_deterministic() {
        assert_eq!(
            default_owner_config("alice"),
            json!({"name": "alice", "created_by": "cyfs-sn"})
        );
    }
}
