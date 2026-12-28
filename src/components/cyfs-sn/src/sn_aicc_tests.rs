use super::*;
use serde_json::json;

fn config(value: serde_json::Value) -> Result<AiccConfig, String> {
    AiccConfig::parse(value.to_string().as_bytes())
}

fn ready(base_url: &str) -> Option<UserAiccInfo> {
    Some(UserAiccInfo {
        state: SnProviderState::Ready,
        base_url: Some(base_url.to_string()),
    })
}

fn not_ready(state: SnProviderState) -> Option<UserAiccInfo> {
    Some(UserAiccInfo {
        state,
        base_url: None,
    })
}

#[test]
fn assignment_follows_user_entry_then_default() {
    let config = config(json!({
        "servers": {
            "bob": "https://bob.web3.devtests.org/kapi/aicc",
            "charlie": "https://charlie.me/kapi/aicc"
        },
        "default": "bob",
        "users": {
            "alice": { "server": "charlie" },
            "eve": { "state": "switching" },
            "frank": { "server": "charlie", "state": "blocked" }
        }
    }))
    .unwrap();

    assert_eq!(
        config.assignment("nobody"),
        ready("https://bob.web3.devtests.org/kapi/aicc")
    );
    assert_eq!(config.assignment("alice"), ready("https://charlie.me/kapi/aicc"));
    assert_eq!(
        config.assignment("eve"),
        not_ready(SnProviderState::Switching)
    );
    assert_eq!(
        config.assignment("frank"),
        not_ready(SnProviderState::Blocked)
    );
}

#[test]
fn servers_without_default_leave_other_users_ineligible() {
    let config = config(json!({
        "servers": { "bob": "https://bob.example/kapi/aicc" },
        "users": { "alice": { "server": "bob" } }
    }))
    .unwrap();

    assert_eq!(config.assignment("alice"), ready("https://bob.example/kapi/aicc"));
    assert_eq!(
        config.assignment("eve"),
        not_ready(SnProviderState::Ineligible)
    );
}

#[test]
fn links_only_config_leaves_the_assignment_to_auth_db() {
    let config = config(json!({
        "recharge_url": "https://sn.example.org/billing/ai-token",
        "manage_url": "https://sn.example.org/userinfo"
    }))
    .unwrap();

    assert_eq!(config.assignment("alice"), None);
}

#[test]
fn invalid_configs_are_rejected() {
    for (value, expected) in [
        (
            json!({ "servers": { "bob": "http://bob.example/kapi/aicc" } }),
            "servers.bob",
        ),
        (
            json!({ "recharge_url": "javascript:alert(1)" }),
            "recharge_url",
        ),
        (json!({ "manage_url": "/userinfo" }), "manage_url"),
        (json!({ "servers": {}, "default": "bob" }), "default"),
        (
            json!({ "servers": {}, "users": { "alice": { "server": "bob" } } }),
            "users.alice",
        ),
        (json!({ "default": "bob" }), "need `servers`"),
        (
            json!({ "servers": {}, "users": { "alice": { "state": "swiching" } } }),
            "swiching",
        ),
        (json!({ "server": {} }), "server"),
    ] {
        let error = config(value.clone()).unwrap_err();
        assert!(error.contains(expected), "{value}: {error}");
    }
}

#[test]
fn file_changes_apply_immediately_and_invalid_content_keeps_the_last_valid_one() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("sn_aicc.json");
    let write = |server: &str| {
        std::fs::write(
            &path,
            json!({
                "servers": {
                    "s1": "https://s1.example/kapi/aicc",
                    "s2": "https://s2.example/kapi/aicc"
                },
                "default": server
            })
            .to_string(),
        )
        .unwrap()
    };
    let current = |file: &AiccConfigFile| file.current().unwrap().unwrap().assignment("alice");

    // 启动时文件还不存在：报错而不是当作没有配置。
    let file = AiccConfigFile::new(Some(path.clone()));
    assert!(file.current().is_err());
    std::fs::write(&path, "{").unwrap();
    assert!(file.current().is_err());

    // 两次内容长度相同，紧接着写入也要生效。
    write("s1");
    assert_eq!(current(&file), ready("https://s1.example/kapi/aicc"));
    write("s2");
    assert_eq!(current(&file), ready("https://s2.example/kapi/aicc"));

    std::fs::write(&path, "{").unwrap();
    assert_eq!(current(&file), ready("https://s2.example/kapi/aicc"));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(current(&file), ready("https://s2.example/kapi/aicc"));

    write("s1");
    assert_eq!(current(&file), ready("https://s1.example/kapi/aicc"));
}

#[test]
fn no_config_path_means_not_configured() {
    assert!(AiccConfigFile::new(None).current().unwrap().is_none());
}
