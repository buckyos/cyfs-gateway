use super::*;
use chrono::Utc;
use serde_json::json;
use std::io::{Read, Write};
use std::sync::Arc;

#[cfg(feature = "wasm")]
#[tokio::test]
async fn wasm_bindings_keep_their_linked_version_across_reloads() {
    use crate::build_externals_from_raw_config;
    use cyfs_gateway_lib::create_process_chain_executor;

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("lib.wasm");
    let config = json!({
        "function_modules": {"lib": {"type": "wasm", "abi": "pc-v1", "file": "lib.wasm"}},
        "functions": {"generation": {"module": "lib", "export": "get_generation"}}
    });
    let chains = serde_json::from_value(json!([{
        "id": "main",
        "blocks": [{"id": "entry", "block": "return --from lib $(generation);"}]
    }]))
    .unwrap();
    let mut versions = Vec::new();
    for version in ["old", "new"] {
        let module = wat::parse_str(format!(
            r#"(module
                (memory (export "memory") 1)
                (data (i32.const 0) "\92\c3\a3{version}")
                (func (export "pc_alloc") (param i32) (result i32) i32.const 64)
                (func (export "get_generation") (param i32 i32) (result i64) i64.const 6)
            )"#
        ))
        .unwrap();
        std::fs::write(&file, module).unwrap();
        let mut generation = config.clone();
        if version == "old" {
            generation["function_worker_threads"] = json!(1);
            generation["function_resource_groups"] = json!({
                "app": {"max_inflight": 2, "max_running": 1}
            });
            generation["function_modules"]["lib"]["resource_group"] = json!("app");
        }
        let (registry, metrics) = build_externals_with_metrics(dir.path(), &generation)
            .await
            .unwrap();
        let (exec, _) = create_process_chain_executor(&chains, None, None, None, Some(registry))
            .await
            .unwrap();
        versions.push((version, exec, metrics));
    }
    std::fs::write(&file, b"invalid").unwrap();
    assert!(
        build_externals_from_raw_config(dir.path(), &config)
            .await
            .is_err()
    );
    assert_ne!(
        versions[0].2.snapshot()["wasm"]["runtime_id"],
        versions[1].2.snapshot()["wasm"]["runtime_id"]
    );
    for (expected, exec, metrics) in versions {
        assert_eq!(metrics.snapshot()["wasm"]["totals"]["calls"], 0);
        assert_eq!(exec.execute_lib().await.unwrap().value(), expected);
        let stats = metrics.snapshot();
        let group = if expected == "old" { "app" } else { "default" };
        assert_eq!(stats["wasm"]["groups"][group]["successes"], 1);
        assert_eq!(stats["wasm"]["totals"]["inflight"], 0);
    }
}

fn test_composition() -> Arc<GatewayComposition> {
    let mut builder =
        crate::GatewayCompositionBuilder::new(crate::GatewayAppProfile::cyfs_gateway());
    builder.install(crate::CoreGatewayModule::new()).unwrap();
    Arc::new(builder.build().unwrap())
}

pub struct TempKeyStore {
    private_key: tokio::sync::Mutex<tempfile::NamedTempFile>,
    public_key: tokio::sync::Mutex<tempfile::NamedTempFile>,
}

impl TempKeyStore {
    pub fn new() -> Self {
        TempKeyStore {
            private_key: tokio::sync::Mutex::new(tempfile::NamedTempFile::new().unwrap()),
            public_key: tokio::sync::Mutex::new(tempfile::NamedTempFile::new().unwrap()),
        }
    }
}

#[async_trait::async_trait]
impl TokenKeyStore for TempKeyStore {
    async fn load_key(&self) -> ControlResult<(EncodingKey, DecodingKey)> {
        let mut private_key = self.private_key.lock().await;
        let mut content: String = String::new();
        private_key
            .read_to_string(&mut content)
            .map_err(into_cmd_err!(ControlErrorCode::Failed))?;
        let private_key = EncodingKey::from_ed_pem(content.as_bytes())
            .map_err(into_cmd_err!(ControlErrorCode::Failed))?;
        let mut public_key = self.public_key.lock().await;
        let mut content: String = String::new();
        public_key
            .read_to_string(&mut content)
            .map_err(into_cmd_err!(ControlErrorCode::Failed))?;

        let public_key: Jwk = serde_json::from_str(content.as_str())
            .map_err(into_cmd_err!(ControlErrorCode::Failed))?;
        let decode_key = DecodingKey::from_jwk(&public_key)
            .map_err(into_cmd_err!(ControlErrorCode::Failed))?;
        Ok((private_key, decode_key))
    }

    async fn save_key(&self, sign_key: String, public_key: Value) -> ControlResult<()> {
        let mut private_key = self.private_key.lock().await;
        private_key.write_all(sign_key.as_bytes()).unwrap();
        let mut public_file = self.public_key.lock().await;
        public_file
            .write_all(serde_json::to_string(&public_key).unwrap().as_bytes())
            .unwrap();
        Ok(())
    }
}

fn test_external_cmd_handler() -> GatewayExternalCmdHandlerRef {
    Arc::new(|_gateway: Arc<Gateway>, _params: Value| async move { Ok(Value::Null) })
}

#[test]
fn external_cmd_registry_rejects_builtin_method() {
    let handler = GatewayCmdHandler::new(
        None,
        Arc::new(crate::config_loader::GatewayConfigParser::new(
            test_composition(),
        )),
    );

    for name in ["reload", "get_function_metrics"] {
        let err = handler
            .register_external_cmd(name, test_external_cmd_handler())
            .unwrap_err();
        assert_eq!(err.code(), ControlErrorCode::InvalidParams);
    }
}

#[test]
fn external_cmd_registry_rejects_duplicate_method() {
    let handler = GatewayCmdHandler::new(
        None,
        Arc::new(crate::config_loader::GatewayConfigParser::new(
            test_composition(),
        )),
    );

    handler
        .register_external_cmd("custom_status", test_external_cmd_handler())
        .unwrap();
    let err = handler
        .register_external_cmd("custom_status", test_external_cmd_handler())
        .unwrap_err();

    assert_eq!(err.code(), ControlErrorCode::InvalidParams);
}

#[test]
fn external_cmd_registry_unregisters_method() {
    let handler = GatewayCmdHandler::new(
        None,
        Arc::new(crate::config_loader::GatewayConfigParser::new(
            test_composition(),
        )),
    );

    handler
        .register_external_cmd("custom_status", test_external_cmd_handler())
        .unwrap();

    assert!(handler.unregister_external_cmd("custom_status").is_some());
    assert!(handler.unregister_external_cmd("custom_status").is_none());
}

#[tokio::test]
async fn test_add_rule_to_existing_block_preserves_priority_and_prepends() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 2,
                        "blocks": {
                            "default": {
                                "priority": 2,
                                "block": "old;"
                            }
                        }
                    }
                }
            }
        },
        "servers": {
            "s1": {
                "type": "http",
                "hook_point": {
                    "main": {
                        "priority": 2,
                        "blocks": {
                            "default": {
                                "priority": 2,
                                "block": "old;"
                            }
                        }
                    }
                }
            },
            "s2": {
                "type": "dir",
                "root_path": ""
            }
        }
    });

    let ret = Gateway::add_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:default",
        "new;",
    );
    assert!(ret.is_ok());
    let updated = ret.unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(2));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    println!("{}", block_str);
    assert_eq!(block_str, "new;\nold;");

    let ret =
        Gateway::add_rule_to_config(raw_config.clone(), "stack:s2:hook_point:main", "new;");
    assert!(ret.is_err());
    let ret = Gateway::add_rule_to_config(raw_config.clone(), "server:s2", "new;");
    assert!(ret.is_err());

    let updated = Gateway::add_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:default1",
        "new;",
    )
    .unwrap();

    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(1));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated =
        Gateway::add_rule_to_config(raw_config.clone(), "stack:s1:main:default1", "new;")
            .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(1));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated = Gateway::add_rule_to_config(
        raw_config.clone(),
        "stack:s1:main:blocks:default1",
        "new;",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(1));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated =
        Gateway::add_rule_to_config(raw_config.clone(), "stack:s1:main", "new;").unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert_eq!(blocks.len(), 2);
    assert!(
        blocks
            .values()
            .any(|block| block["block"].as_str() == Some("new;"))
    );
    let updated = Gateway::add_rule_to_config(raw_config.clone(), "stack:s1", "new;").unwrap();
    let chains = updated["stacks"]["s1"]["hook_point"].as_object().unwrap();
    assert_eq!(chains.len(), 2);
    assert!(chains.values().any(|chain| {
        chain["blocks"].as_object().is_some_and(|blocks| {
            blocks
                .values()
                .any(|block| block["block"].as_str() == Some("new;"))
        })
    }));
}

#[tokio::test]
async fn test_rule_ops_support_custom_mount_point() {
    let raw_config = json!({
        "servers": {
            "s1": {
                "type": "http",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "default": {
                                "priority": 1,
                                "block": "hook;"
                            }
                        }
                    }
                },
                "post_hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 1,
                                "block": "a\nb"
                            }
                        }
                    }
                }
            }
        }
    });

    let updated =
        Gateway::add_rule_to_config(raw_config, "server:s1:post_hook_point:main:b2", "new;")
            .unwrap();
    let content = updated["servers"]["s1"]["post_hook_point"]["main"]["blocks"]["b2"]["block"]
        .as_str()
        .unwrap();
    assert_eq!(content, "new;");

    let updated =
        Gateway::append_rule_to_config(updated, "server:s1:post_hook_point:main:b2", "tail;")
            .unwrap();
    let content = updated["servers"]["s1"]["post_hook_point"]["main"]["blocks"]["b2"]["block"]
        .as_str()
        .unwrap();
    assert_eq!(content, "new;\ntail;");

    let updated = Gateway::insert_rule_to_config(
        updated,
        "server:s1:post_hook_point:main:b2",
        1,
        "head;",
    )
    .unwrap();
    let content = updated["servers"]["s1"]["post_hook_point"]["main"]["blocks"]["b2"]["block"]
        .as_str()
        .unwrap();
    assert_eq!(content, "head;\nnew;\ntail;");

    let updated =
        Gateway::set_rule_in_config(updated, "server:s1:post_hook_point:main:b2", "replaced;")
            .unwrap();
    let content = updated["servers"]["s1"]["post_hook_point"]["main"]["blocks"]["b2"]["block"]
        .as_str()
        .unwrap();
    assert_eq!(content, "replaced;");

    let updated =
        Gateway::move_rule_in_config(updated, "server:s1:post_hook_point:main", 9).unwrap();
    let priority = updated["servers"]["s1"]["post_hook_point"]["main"]["priority"]
        .as_i64()
        .unwrap();
    assert_eq!(priority, 9);

    let updated =
        Gateway::remove_rule_from_config(updated, "server:s1:post_hook_point:main:b2").unwrap();
    assert!(updated["servers"]["s1"]["post_hook_point"]["main"]["blocks"]["b2"].is_null());
}

#[tokio::test]
async fn test_append_rule_to_config_adds_lowest_priority_and_appends_text() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 2,
                                "block": "old1\nold2"
                            }
                        }
                    }
                }
            }
        },
        "servers": {
            "s1": {
                "type": "http",
                "hook_point": {
                    "main": {
                        "priority": 2,
                        "blocks": {
                            "default": {
                                "priority": 2,
                                "block": "old;"
                            }
                        }
                    }
                }
            },
            "s2": {
                "type": "dir",
                "root_path": ""
            }
        }
    });

    // append into existing block
    let updated = Gateway::append_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b1",
        "new",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(2));
    let content = block.get("block").and_then(|v| v.as_str()).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert!(lines.ends_with(&["old1", "old2", "new"]));

    let ret =
        Gateway::append_rule_to_config(raw_config.clone(), "stack:s2:hook_point:main", "new;");
    assert!(ret.is_err());
    let ret = Gateway::append_rule_to_config(raw_config.clone(), "server:s2", "new;");
    assert!(ret.is_err());

    // append new block should get lowest priority (max+1)
    let updated = Gateway::append_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b2",
        "newblock",
    )
    .unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    let p1 = blocks
        .get("b1")
        .and_then(|v| v.get("priority"))
        .and_then(|v| v.as_i64())
        .unwrap();
    let p2 = blocks
        .get("b2")
        .and_then(|v| v.get("priority"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(p2 > p1);

    let updated = Gateway::append_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:default1",
        "new;",
    )
    .unwrap();

    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(3));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated =
        Gateway::append_rule_to_config(raw_config.clone(), "stack:s1:main:default1", "new;")
            .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(3));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated = Gateway::append_rule_to_config(
        raw_config.clone(),
        "stack:s1:main:blocks:default1",
        "new;",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["default1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(3));
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert_eq!(block_str, "new;");

    let updated =
        Gateway::append_rule_to_config(raw_config.clone(), "stack:s1:main", "new;").unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert_eq!(blocks.len(), 2);
    assert!(
        blocks
            .values()
            .any(|block| block["block"].as_str() == Some("new;"))
    );
    let updated =
        Gateway::append_rule_to_config(raw_config.clone(), "stack:s1", "new;").unwrap();
    let chains = updated["stacks"]["s1"]["hook_point"].as_object().unwrap();
    assert_eq!(chains.len(), 2);
    assert!(chains.values().any(|chain| {
        chain["blocks"].as_object().is_some_and(|blocks| {
            blocks
                .values()
                .any(|block| block["block"].as_str() == Some("new;"))
        })
    }));
}

#[tokio::test]
async fn test_insert_rule_to_config() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 5,
                        "blocks": {
                            "b1": {
                                "priority": 5,
                                "block": "l1\nl3"
                            }
                        }
                    }
                }
            }
        }
    });

    // insert inside existing block
    let updated = Gateway::insert_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b1",
        2,
        "l2",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(5));
    let lines: Vec<&str> = block
        .get("block")
        .and_then(|v| v.as_str())
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines, vec!["l1", "l2", "l3"]);

    // insert new block with given priority
    let updated = Gateway::insert_rule_to_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b2",
        10,
        "nb",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b2"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(10));
    assert_eq!(block.get("block").and_then(|v| v.as_str()), Some("nb"));

    // insert new chain and block with given priority
    let updated =
        Gateway::insert_rule_to_config(raw_config.clone(), "stack:s1:new_chain", 7, "nc")
            .unwrap();
    let chain = updated["stacks"]["s1"]["hook_point"]["new_chain"]
        .as_object()
        .unwrap();
    assert_eq!(chain.get("priority").and_then(|v| v.as_i64()), Some(7));
    let blocks = chain.get("blocks").and_then(|v| v.as_object()).unwrap();
    let b = blocks.values().next().unwrap().as_object().unwrap();
    assert_eq!(b.get("priority").and_then(|v| v.as_i64()), Some(7));
    assert_eq!(b.get("block").and_then(|v| v.as_str()), Some("nc"));
}

#[tokio::test]
async fn test_move_rule_updates_priority_and_lines() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 5,
                        "blocks": {
                            "b1": {
                                "priority": 10,
                                "block": "l1\nl2\nl3\nl4\n"
                            },
                            "b2": {
                                "priority": 20,
                                "block": "keep;"
                            }
                        }
                    },
                    "other": {
                        "priority": 8,
                        "blocks": {
                            "x1": {
                                "priority": 1,
                                "block": "x;"
                            }
                        }
                    }
                }
            }
        }
    });

    // move chain priority
    let updated =
        Gateway::move_rule_in_config(raw_config.clone(), "stack:s1:hook_point:other", 2)
            .unwrap();
    let chains = updated["stacks"]["s1"]["hook_point"].as_object().unwrap();
    assert_eq!(
        chains
            .get("other")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(2)
    );
    assert_eq!(
        chains
            .get("main")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(5)
    );

    let updated =
        Gateway::move_rule_in_config(raw_config.clone(), "stack:s1:other", 2).unwrap();
    let chains = updated["stacks"]["s1"]["hook_point"].as_object().unwrap();
    assert_eq!(
        chains
            .get("other")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(2)
    );
    assert_eq!(
        chains
            .get("main")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(5)
    );

    let updated = Gateway::move_rule_in_config(raw_config.clone(), "stack:2other", 2);
    assert!(updated.is_err());

    // move block priority
    let updated =
        Gateway::move_rule_in_config(raw_config.clone(), "stack:s1:hook_point:main:b2", -1)
            .unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert_eq!(
        blocks
            .get("b2")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(-1)
    );
    assert_eq!(
        blocks
            .get("b1")
            .and_then(|v| v.get("priority"))
            .and_then(|v| v.as_i64()),
        Some(10)
    );

    // move single line to top, keep trailing newline
    let updated =
        Gateway::move_rule_in_config(raw_config.clone(), "stack:s1:hook_point:main:b1:3", 1)
            .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(content, "l3\nl1\nl2\nl4\n");

    // move multiple lines toward end
    let updated =
        Gateway::move_rule_in_config(raw_config.clone(), "stack:s1:hook_point:main:b1:1:2", 3)
            .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(content, "l3\nl4\nl1\nl2\n");

    // move multiple lines toward end
    let updated =
        Gateway::move_rule_in_config(raw_config, "stack:s1:hook_point:main:b1:1:2", 30)
            .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(content, "l3\nl4\nl1\nl2\n");
}

#[tokio::test]
async fn test_set_rule_in_config() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 5,
                                "block": "a\nb\nc\n"
                            },
                            "b2": {
                                "priority": 6,
                                "block": "keep;"
                            }
                        }
                    }
                }
            }
        }
    });

    // replace whole block content, priority unchanged
    let updated = Gateway::set_rule_in_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b1",
        "new_block",
    )
    .unwrap();
    let block = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(
        block.get("block").and_then(|v| v.as_str()),
        Some("new_block")
    );
    assert_eq!(
        updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b2"]["block"].as_str(),
        Some("keep;")
    );

    // replace chain rules with a single block, keep first block id and priority
    let updated = Gateway::set_rule_in_config(
        raw_config.clone(),
        "stack:s1:hook_point:main",
        "chain_new",
    )
    .unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert_eq!(blocks.len(), 1);
    let block = blocks.get("b1").unwrap().as_object().unwrap();
    assert_eq!(block.get("priority").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(
        block.get("block").and_then(|v| v.as_str()),
        Some("chain_new")
    );

    // replace specific line range, preserve trailing newline
    let updated = Gateway::set_rule_in_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b1:2",
        "middle",
    )
    .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(content, "a\nmiddle\nc\n");

    // replace multiple lines
    let updated = Gateway::set_rule_in_config(
        raw_config.clone(),
        "stack:s1:hook_point:main:b1:1:2",
        "x\ny",
    )
    .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(content, "x\ny\nc\n");
}

#[tokio::test]
async fn test_set_rule_in_config_invalid_range() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 1,
                                "block": "only\n"
                            }
                        }
                    }
                }
            }
        }
    });

    let err =
        Gateway::set_rule_in_config(raw_config.clone(), "stack:s1:hook_point:main:b1:0", "x");
    assert!(err.is_err());
    let err = Gateway::set_rule_in_config(raw_config, "stack:s1:hook_point:main:b1:5", "x");
    assert!(err.is_err());
}

#[tokio::test]
async fn test_set_rule_in_config_invalid_config_type_and_dns_server() {
    let raw_config = json!({
        "servers": {
            "dns1": {
                "type": "dns",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "default": {
                                "priority": 1,
                                "block": "a;"
                            }
                        }
                    }
                }
            }
        }
    });

    let err = Gateway::set_rule_in_config(
        raw_config.clone(),
        "invalid:dns1:hook_point:main:default",
        "b;",
    );
    assert!(err.is_err());

    let updated =
        Gateway::set_rule_in_config(raw_config, "server:dns1:hook_point:main:default", "b;")
            .unwrap();
    let block = updated["servers"]["dns1"]["hook_point"]["main"]["blocks"]["default"]
        .as_object()
        .unwrap();
    assert_eq!(block.get("block").and_then(|v| v.as_str()), Some("b;"));
}

#[tokio::test]
async fn test_add_and_remove_dispatch_to_config() {
    let raw_config = json!({
        "stacks": {}
    });

    // default protocol tcp, port only
    let (updated, stack_id) =
        Gateway::add_dispatch_to_config(raw_config.clone(), "18080", "192.168.0.1:1900", None)
            .unwrap();
    assert_eq!(stack_id, "dispatch_tcp_0_0_0_0_18080");
    let stack = updated["stacks"][stack_id.as_str()].as_object().unwrap();
    assert_eq!(
        stack.get("bind").and_then(|v| v.as_str()),
        Some("0.0.0.0:18080")
    );
    assert_eq!(stack.get("protocol").and_then(|v| v.as_str()), Some("tcp"));
    let block = stack["hook_point"]["main"]["blocks"]["default"]
        .as_object()
        .unwrap();
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert!(block_str.contains("tcp:///192.168.0.1:1900"));

    // udp with explicit ip
    let (updated, stack_id_udp) = Gateway::add_dispatch_to_config(
        raw_config.clone(),
        "0.0.0.0:8080",
        "10.0.0.1:9000",
        Some("udp"),
    )
    .unwrap();
    assert_eq!(stack_id_udp, "dispatch_udp_0_0_0_0_8080");
    let stack = updated["stacks"][stack_id_udp.as_str()]
        .as_object()
        .unwrap();
    assert_eq!(
        stack.get("bind").and_then(|v| v.as_str()),
        Some("0.0.0.0:8080")
    );
    assert_eq!(stack.get("protocol").and_then(|v| v.as_str()), Some("udp"));
    let block = stack["hook_point"]["main"]["blocks"]["default"]
        .as_object()
        .unwrap();
    let block_str = block.get("block").and_then(|v| v.as_str()).unwrap();
    assert!(block_str.contains("udp:///10.0.0.1:9000"));

    // duplicate add
    let dup = Gateway::add_dispatch_to_config(
        updated.clone(),
        "0.0.0.0:8080",
        "10.0.0.1:9000",
        Some("udp"),
    );
    assert!(dup.is_err());

    // remove existing
    let (removed, removed_id) =
        Gateway::remove_dispatch_from_config(updated, "0.0.0.0:8080", Some("udp")).unwrap();
    assert_eq!(removed_id, "dispatch_udp_0_0_0_0_8080");
    assert!(removed["stacks"].get(removed_id).is_none());

    // remove missing
    let err = Gateway::remove_dispatch_from_config(removed, "0.0.0.0:8080", Some("udp"));
    assert!(err.is_err());

    // invalid target
    let err = Gateway::add_dispatch_to_config(raw_config.clone(), "18080", "bad_target", None);
    assert!(err.is_err());

    // invalid protocol
    let err =
        Gateway::add_dispatch_to_config(raw_config, "18080", "192.168.0.1:1900", Some("http"));
    assert!(err.is_err());
}

#[tokio::test]
async fn test_add_and_remove_router_to_config() {
    let raw_config = json!({
        "servers": {}
    });

    // create with generated server id, http target with trailing slash
    let (updated, sid, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        None,
        "/sn",
        "http://127.0.0.1:9000/",
    )
    .unwrap();
    assert!(sid.starts_with("router_"));
    let server = updated["servers"][sid.as_str()].as_object().unwrap();
    assert_eq!(server.get("type").and_then(|v| v.as_str()), Some("http"));
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    assert_eq!(blocks.len(), 1);
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"starts-with ${REQ.path} "/sn" && rewrite ${REQ.path} "/sn*" "*" && forward "http://127.0.0.1:9000";"#
    );

    let (updated, removed_id) = Gateway::remove_router_from_config(
        updated,
        Some(sid.as_str()),
        "/sn",
        "http://127.0.0.1:9000/",
    )
    .unwrap();
    assert_eq!(removed_id, sid);
    assert!(updated["servers"].get(&removed_id).is_none());

    let (updated, sid, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        None,
        "/sn/",
        "http://127.0.0.1:9000/",
    )
    .unwrap();
    assert!(sid.starts_with("router_"));
    let server = updated["servers"][sid.as_str()].as_object().unwrap();
    assert_eq!(server.get("type").and_then(|v| v.as_str()), Some("http"));
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    assert_eq!(blocks.len(), 1);
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"starts-with ${REQ.path} "/sn/" && rewrite ${REQ.path} "/sn/*" "/*" && forward "http://127.0.0.1:9000";"#
    );

    let (updated, sid, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        None,
        "/sn/*",
        "http://127.0.0.1:9000/",
    )
    .unwrap();
    assert!(sid.starts_with("router_"));
    let server = updated["servers"][sid.as_str()].as_object().unwrap();
    assert_eq!(server.get("type").and_then(|v| v.as_str()), Some("http"));
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    assert_eq!(blocks.len(), 1);
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"match ${REQ.path} "/sn/*" && rewrite ${REQ.path} "/sn/*" "/*" && forward "http://127.0.0.1:9000";"#
    );

    let (updated, sid, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        None,
        "/sn/*",
        "http://127.0.0.1:9000/api/",
    )
    .unwrap();
    assert!(sid.starts_with("router_"));
    let server = updated["servers"][sid.as_str()].as_object().unwrap();
    assert_eq!(server.get("type").and_then(|v| v.as_str()), Some("http"));
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    assert_eq!(blocks.len(), 1);
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"match ${REQ.path} "/sn/*" && rewrite ${REQ.path} "/sn/*" "/api/*" && forward "http://127.0.0.1:9000";"#
    );

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "http://127.0.0.1:9000/$1",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"match-reg ${REQ.path} "^/static/(.*)$" && rewrite ${REQ.path} "^/static/(.*)$" "/$1" && forward "http://127.0.0.1:9000";"#));

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "http://127.0.0.1:9000/api/$1",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"match-reg ${REQ.path} "^/static/(.*)$" && rewrite ${REQ.path} "^/static/(.*)$" "/api/$1" && forward "http://127.0.0.1:9000";"#));

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "http://127.0.0.1:9000/api/",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"match-reg ${REQ.path} "^/static/(.*)$" && rewrite ${REQ.path} "/*" "/api/*" && forward "http://127.0.0.1:9000";"#
    );

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "http://127.0.0.1:9000",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert_eq!(
        rule,
        r#"match-reg ${REQ.path} "^/static/(.*)$" && forward "http://127.0.0.1:9000";"#
    );

    // create with local dir target and explicit server id
    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "/static/*",
        "/www/",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"match ${REQ.path} "/static/*" && rewrite ${REQ.path} "/static/*" "/*" && call-server"#));
    // dir server created
    assert!(
        updated["servers"]
            .as_object()
            .unwrap()
            .keys()
            .any(|k| k.starts_with("router_dir_"))
    );

    let (updated, removed_id) =
        Gateway::remove_router_from_config(updated, Some("router_test"), "/static/*", "/www/")
            .unwrap();
    let servers = updated["servers"].as_object().unwrap();
    let server = servers.get(&removed_id);
    assert!(server.is_none());

    // create with local dir target and explicit server id
    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "/static/",
        "/www/",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"starts-with ${REQ.path} "/static/" && rewrite ${REQ.path} "/static/*" "/*" && call-server"#));

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "/static/",
        "/www",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    println!("{}", serde_json::to_string_pretty(&updated).unwrap());
    assert!(rule.starts_with(r#"starts-with ${REQ.path} "/static/" && call-server"#));

    // create with local dir target and explicit server id
    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "/static",
        "/www/",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"starts-with ${REQ.path} "/static" && rewrite ${REQ.path} "/static*" "*" && call-server"#));

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "/static",
        "/www",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"starts-with ${REQ.path} "/static" && call-server"#));

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "/www/$1",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"match-reg ${REQ.path} "^/static/(.*)$" && rewrite ${REQ.path} "^/static/(.*)$" "/$1" && call-server"#));
    let (updated, removed_id) = Gateway::remove_router_from_config(
        updated,
        Some("router_test"),
        "~^/static/(.*)$",
        "/www/$1",
    )
    .unwrap();
    let servers = updated["servers"].as_object().unwrap();
    let server = servers.get(&removed_id);
    assert!(server.is_none());

    let (updated, sid2, _) = Gateway::add_router_to_config(
        raw_config.clone(),
        Some("router_test"),
        "~^/static/(.*)$",
        "/www/",
    )
    .unwrap();
    assert_eq!(sid2, "router_test");
    let server = updated["servers"][sid2.as_str()].as_object().unwrap();
    let blocks = server["hook_point"]["main"]["blocks"].as_object().unwrap();
    let rule = blocks.values().next().unwrap()["block"]
        .as_str()
        .unwrap()
        .to_string();
    println!("{}", rule);
    assert!(rule.starts_with(r#"match-reg ${REQ.path} "^/static/(.*)$" && call-server"#));
}

#[tokio::test]
async fn test_remove_rule_from_config() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 2,
                        "blocks": {
                            "b1": {
                                "priority": 2,
                                "block": "old;"
                            },
                            "b2": {
                                "priority": 3,
                                "block": "old2;"
                            }
                        }
                    },
                    "main2": {
                        "priority": 2,
                        "blocks": {
                            "b1": {
                                "priority": 2,
                                "block": "old;"
                            },
                            "b2": {
                                "priority": 3,
                                "block": "old2;"
                            }
                        }
                    }
                }
            }
        }
    });

    // remove a specific block
    let updated =
        Gateway::remove_rule_from_config(raw_config.clone(), "stack:s1:hook_point:main:b1")
            .unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert!(!blocks.contains_key("b1"));
    assert!(blocks.contains_key("b2"));

    // remove last block should drop chain
    let updated =
        Gateway::remove_rule_from_config(updated, "stack:s1:hook_point:main:b2").unwrap();
    assert!(updated["stacks"]["s1"]["hook_point"].get("main").is_none());

    // single chain/block guard
    let single = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 1,
                                "block": "only;"
                            }
                        }
                    }
                }
            }
        }
    });
    let err = Gateway::remove_rule_from_config(single, "stack:s1:hook_point:main:b1");
    assert!(err.is_err());
}

#[tokio::test]
async fn test_remove_rule_from_config_line_range() {
    let raw_config = json!({
        "stacks": {
            "s1": {
                "protocol": "tcp",
                "bind": "0.0.0.0:1",
                "hook_point": {
                    "main": {
                        "priority": 1,
                        "blocks": {
                            "b1": {
                                "priority": 1,
                                "block": "line1\nline2\nline3\n"
                            },
                            "b2": {
                                "priority": 2,
                                "block": "keep;"
                            }
                        }
                    }
                }
            }
        }
    });

    // remove middle line
    let updated =
        Gateway::remove_rule_from_config(raw_config.clone(), "stack:s1:hook_point:main:b1:2")
            .unwrap();
    let content = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]["b1"]["block"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(content.contains("line1"));
    assert!(content.contains("line3"));
    assert!(!content.contains("line2"));

    // remove remaining lines, block should be removed but chain stays because b2 exists
    let updated =
        Gateway::remove_rule_from_config(updated, "stack:s1:hook_point:main:b1:1:2").unwrap();
    let blocks = updated["stacks"]["s1"]["hook_point"]["main"]["blocks"]
        .as_object()
        .unwrap();
    assert!(!blocks.contains_key("b1"));
    assert!(blocks.contains_key("b2"));

    let updated = Gateway::remove_rule_from_config(updated, "stack:s1:hook_point:main:b2:1:2");
    assert!(updated.is_err());
}

#[tokio::test]
async fn test_local_token_manager_create_success() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let timestamp = Utc::now().timestamp() as u64;
    let mut sha256 = sha2::Sha256::new();
    sha256.update(format!("{}_{}_{}", user_name, password, timestamp));
    let password_hash = hex::encode(sha256.finalize()).to_lowercase();

    let result = manager.create(&user_name, &password_hash, timestamp).await;
    assert!(result.is_ok());
    assert!(!result.unwrap().is_empty());
}

#[tokio::test]
async fn test_local_token_manager_create_expired() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let timestamp = (Utc::now().timestamp() - 121) as u64; // 121 seconds old, should be expired
    let mut sha256 = sha2::Sha256::new();
    sha256.update(format!("{}_{}_{}", user_name, password, timestamp));
    let password_hash = hex::encode(sha256.finalize()).to_lowercase();

    let result = manager.create(&user_name, &password_hash, timestamp).await;
    assert!(result.is_err());
    let error = result.err().unwrap();
    assert_eq!(error.code(), ControlErrorCode::Expired);
}

#[tokio::test]
async fn test_local_token_manager_create_invalid_user() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let timestamp = Utc::now().timestamp() as u64;
    let mut sha256 = sha2::Sha256::new();
    sha256.update(format!("{}_{}_{}", "wrong_user", password, timestamp));
    let password_hash = hex::encode(sha256.finalize()).to_lowercase();

    let result = manager
        .create("wrong_user", &password_hash, timestamp)
        .await;
    assert!(result.is_err());
    let error = result.err().unwrap();
    assert_eq!(error.code(), ControlErrorCode::InvalidUserName);
}

#[tokio::test]
async fn test_local_token_manager_create_invalid_password() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let timestamp = Utc::now().timestamp() as u64;
    let mut sha256 = sha2::Sha256::new();
    sha256.update(format!("{}_{}_{}", user_name, "wrong_password", timestamp));
    let password_hash = hex::encode(sha256.finalize()).to_lowercase();

    let result = manager.create(&user_name, &password_hash, timestamp).await;
    assert!(result.is_err());
    let error = result.err().unwrap();
    assert_eq!(error.code(), ControlErrorCode::InvalidPassword);
}

#[tokio::test]
async fn test_local_token_manager_verify_and_renew_success() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let timestamp = Utc::now().timestamp() as u64;
    let mut sha256 = sha2::Sha256::new();
    sha256.update(format!("{}_{}_{}", user_name, password, timestamp));
    let password_hash = hex::encode(sha256.finalize()).to_lowercase();

    let token = manager
        .create(&user_name, &password_hash, timestamp)
        .await
        .unwrap();
    let result = manager.verify_and_renew(&token).await;

    assert!(result.is_ok());
    // Should return Some(new_token) for valid tokens that have expiration
    assert!(result.unwrap().is_some());
}

#[tokio::test]
async fn test_local_token_manager_verify_and_renew_invalid_token() {
    let user_name = "test_user".to_string();
    let password = "test_password".to_string();
    let store = TempKeyStore::new();
    let manager = LocalTokenManager::new(
        Some(user_name.clone()),
        Some(password.clone()),
        "cyfs-gateway",
        store,
    )
    .await;
    assert!(manager.is_ok());
    let manager = manager.unwrap();

    let invalid_token = "invalid.token.string";
    let result = manager.verify_and_renew(invalid_token).await;

    assert!(result.is_err());
    let error = result.err().unwrap();
    assert_eq!(error.code(), ControlErrorCode::InvalidToken);
}

#[test]
fn test_saved_config_patch_apply_when_user_not_changed() {
    let base = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80"
            }
        }
    });
    let current = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:8080"
            },
            "s2": {
                "bind": "0.0.0.0:81"
            }
        }
    });

    let patch = build_saved_config_patch(&base, &current);
    let merged = apply_saved_config_patch(base, &patch);
    assert_eq!(merged, current);
}

#[test]
fn test_saved_config_patch_skip_when_user_changed() {
    let base = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80"
            }
        }
    });
    let saved_current = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:8080"
            }
        }
    });
    let user_changed = json!({
        "stacks": {
            "s1": {
                "bind": "127.0.0.1:80"
            }
        }
    });

    let patch = build_saved_config_patch(&base, &saved_current);
    let merged = apply_saved_config_patch(user_changed.clone(), &patch);
    assert_eq!(merged, user_changed);
}

#[test]
fn test_saved_config_patch_records_value_update() {
    let base = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80"
            }
        }
    });
    let current = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:8080"
            }
        }
    });

    let patch = build_saved_config_patch(&base, &current);
    assert_eq!(patch.changes.len(), 1);
    let change = &patch.changes[0];
    assert_eq!(change.path, vec!["stacks", "s1", "bind"]);
    assert!(change.base_exists);
    assert!(change.value_exists);
    assert_eq!(change.base, json!("0.0.0.0:80"));
    assert_eq!(change.value, json!("0.0.0.0:8080"));
}

#[test]
fn test_saved_config_patch_apply_delete_when_user_not_changed() {
    let base = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80",
                "desc": "old"
            }
        }
    });
    let current = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80"
            }
        }
    });

    let patch = build_saved_config_patch(&base, &current);
    let delete_change = patch
        .changes
        .iter()
        .find(|c| c.path == vec!["stacks", "s1", "desc"])
        .expect("delete change missing");
    assert!(delete_change.base_exists);
    assert!(!delete_change.value_exists);
    assert_eq!(delete_change.base, json!("old"));

    let merged = apply_saved_config_patch(base, &patch);
    assert_eq!(merged, current);
}

#[test]
fn test_saved_config_patch_skip_delete_when_user_changed() {
    let base = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80",
                "desc": "old"
            }
        }
    });
    let saved_current = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80"
            }
        }
    });
    let user_changed = json!({
        "stacks": {
            "s1": {
                "bind": "0.0.0.0:80",
                "desc": "user-updated"
            }
        }
    });

    let patch = build_saved_config_patch(&base, &saved_current);
    let merged = apply_saved_config_patch(user_changed.clone(), &patch);
    assert_eq!(merged, user_changed);
}

struct TestServerControl;

#[async_trait::async_trait]
impl GatewayControlCmdHandler for TestServerControl {
    async fn handle(&self, _method: &str, _params: Value) -> ControlResult<Value> {
        Ok(Value::Null)
    }
}

#[async_trait::async_trait]
impl CyfsTokenFactory for TestServerControl {
    async fn create(
        &self,
        _use_name: &str,
        _password: &str,
        _timestamp: u64,
    ) -> ControlResult<String> {
        Ok("token".to_string())
    }
}

#[async_trait::async_trait]
impl CyfsTokenVerifier for TestServerControl {
    async fn verify_and_renew(&self, _token: &str) -> ControlResult<Option<String>> {
        Ok(None)
    }
}

#[tokio::test]
async fn test_build_servers_skips_dir_server_with_missing_root() {
    let mut builder = crate::GatewayServerRegistryBuilder::new();
    crate::server_registry::register_core_gateway_servers(&mut builder).unwrap();
    let registry = builder.build().unwrap();

    let temp_dir = tempfile::tempdir().unwrap();
    let configs = vec![
        registry
            .parse_server_config(json!({
                "id": "site-ok",
                "type": "dir",
                "root_path": temp_dir.path().to_string_lossy()
            }))
            .unwrap(),
        registry
            .parse_server_config(json!({
                "id": "site-missing",
                "type": "dir",
                "root_path": temp_dir.path().join("missing").to_string_lossy()
            }))
            .unwrap(),
    ];

    let mut acme_config = CertManagerConfig::default();
    acme_config.keystore_path = temp_dir.path().to_string_lossy().to_string();
    let acme_manager = AcmeCertManager::create(acme_config).await.unwrap();
    let control = Arc::new(TestServerControl);
    let control_handler: Arc<dyn GatewayControlCmdHandler> = control.clone();
    let server_manager: ServerManagerRef = Arc::new(ServerManager::new());
    let servers = build_servers(
        &registry,
        &configs,
        GatewayServerRuntimeInputs {
            global_process_chains: Arc::new(GlobalProcessChains::new()),
            externals: Arc::new(ProcessChainExternals::new()),
            tunnel_manager: TunnelManager::new(),
            global_collection_manager: GlobalCollectionManager::new(),
            acme_manager,
            capabilities: Arc::new(GatewayRuntimeCapabilities::default()),
            control_handler: Arc::downgrade(&control_handler),
            control_token_verifier: control.clone(),
            control_token_factory: control,
        },
        &server_manager,
    )
    .await
    .unwrap();
    server_manager.replace_all(servers);

    assert!(server_manager.get_server("site-ok").is_some());
    assert!(server_manager.get_server("site-missing").is_none());
}
