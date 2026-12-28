use super::common::{ok_response, parse_params, RpcCallResult};
use super::errors::{parse_error, reason_error, SnApiErrorCode};
use crate::sn_aicc::require_https;
use crate::sn_authority::{require_sn_device, AuthContext};
use crate::{SNServer, SnErrorCode, UserAiccInfo};
use ::kRPC::{RPCErrors, RPCRequest, RPCResponse};
use cyfs_gateway_api::{SnProviderProfileResp, SnProviderState};
use log::warn;
use serde::Deserialize;

#[derive(Deserialize)]
struct ProviderProfileReq {
    did: String,
}

pub(crate) async fn handle_aicc(server: &SNServer, req: RPCRequest) -> RpcCallResult<RPCResponse> {
    match req.method.as_str() {
        "provider.profile" => provider_profile(server, req).await,
        _ => Err(RPCErrors::UnknownMethod(req.method)),
    }
}

/// 查询可能触发老账号激活（由 AuthDB provider 受理），所以先完成设备验签和
/// `did` 核对，再读取分配。用户只由 token 得出。
async fn provider_profile(server: &SNServer, req: RPCRequest) -> RpcCallResult<RPCResponse> {
    let AuthContext::Device { zone: username, .. } = require_sn_device(server, &req).await? else {
        return Err(parse_error(
            SnApiErrorCode::InvalidToken,
            "provider.profile requires a device token",
        ));
    };
    let params: ProviderProfileReq = parse_params(&req)?;
    if params.did != format!("did:bns:{username}") {
        return Err(parse_error(
            SnApiErrorCode::CrossUserAccessDenied,
            format!("did {} is not the owner DID of the device's zone", params.did),
        ));
    }

    let Some(config) = server.aicc_config().current().map_err(|_| unavailable())? else {
        // 不能返回 Unknown method：对方会把 SN 当成普通 AICC 直接登录。
        return ok_response(&req, not_ready(SnProviderState::Ineligible));
    };
    let assignment = match config.assignment(username.as_str()) {
        Some(assignment) => assignment,
        None => match server.auth_db().get_user_aicc(username.as_str()).await {
            Ok(assignment) => assignment.unwrap_or(UserAiccInfo {
                state: SnProviderState::Ineligible,
                base_url: None,
            }),
            // 账号停用、激活凭据冲突：重试没有用，要用户去处理账号。
            Err(error) if matches!(error.code(), SnErrorCode::Blocked | SnErrorCode::Conflict) => {
                warn!("AICC assignment of {} is blocked: {}", username, error);
                UserAiccInfo {
                    state: SnProviderState::Blocked,
                    base_url: None,
                }
            }
            Err(error) => {
                warn!("query AICC assignment of {} failed: {}", username, error);
                return Err(unavailable());
            }
        },
    };

    let mut profile = if assignment.state == SnProviderState::Ready {
        let base_url = assignment.base_url.unwrap_or_default();
        require_https(base_url.as_str()).map_err(|error| {
            warn!("AICC assignment of {} is unusable: {}", username, error);
            unavailable()
        })?;
        SnProviderProfileResp {
            state: SnProviderState::Ready,
            base_url: Some(base_url),
            recharge_url: None,
            manage_url: None,
            message: None,
        }
    } else {
        not_ready(assignment.state)
    };
    profile.recharge_url = config.recharge_url.clone();
    profile.manage_url = config.manage_url.clone();
    ok_response(&req, profile)
}

fn not_ready(state: SnProviderState) -> SnProviderProfileResp {
    let message = match state {
        SnProviderState::Ready => None,
        SnProviderState::Pending => {
            Some("AI service is being set up for your SN account. It will be ready shortly.")
        }
        SnProviderState::Switching => Some(
            "Your SN account is moving to another AI server. Service resumes automatically when it is done.",
        ),
        SnProviderState::Blocked => {
            Some("AI service for your SN account is on hold. Check your account on the SN website.")
        }
        SnProviderState::Ineligible => Some("This SN does not provide AI service for your account."),
    };
    SnProviderProfileResp {
        state,
        base_url: None,
        recharge_url: None,
        manage_url: None,
        message: message.map(ToString::to_string),
    }
}

/// 具体原因只写日志，不返回给设备。
fn unavailable() -> RPCErrors {
    reason_error(
        SnApiErrorCode::AiccProfileUnavailable,
        "the AICC assignment is temporarily unavailable, try again later",
    )
}
