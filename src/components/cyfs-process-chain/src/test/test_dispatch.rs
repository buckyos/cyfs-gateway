use crate::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn link(script: &str, env: &HookPointEnv) -> ProcessChainLibExecutor {
    let hook = HookPoint::new("dispatch");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hook.load_process_chain_lib("dispatch", 0, &xml)
        .await
        .unwrap();
    env.link_hook_point(&hook)
        .await
        .unwrap()
        .prepare_exec_lib("dispatch")
        .unwrap()
}

#[tokio::test]
async fn literal_control_results_retain_type_and_scope() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    for (literal, expected) in [
        ("", CollectionValue::String(String::new())),
        ("true", CollectionValue::Bool(true)),
        ("null", CollectionValue::Null),
        ("42", CollectionValue::Number(NumberValue::Int(42))),
        ("1.25", CollectionValue::Number(NumberValue::Float(1.25))),
        (r#""42""#, CollectionValue::String("42".into())),
    ] {
        for (name, level) in [
            ("return", CommandControlLevel::Block),
            ("return --from chain", CommandControlLevel::Chain),
            ("return --from lib", CommandControlLevel::Lib),
            ("error --from lib", CommandControlLevel::Lib),
        ] {
            let script = format!("{name} {literal}; reject;");
            let result = link(&script, &env).await.execute_lib().await.unwrap();
            let control = match (name, result.as_control()) {
                ("error --from lib", Some(CommandControl::Error(value))) => value,
                (cmd, Some(CommandControl::Return(value))) if cmd.starts_with("return") => value,
                _ => panic!("{script}: {result:?}"),
            };
            assert_eq!(control.level, level);
            assert_eq!(control.value, expected, "{script}");
        }
        let result = link(&format!("exit {literal};"), &env)
            .await
            .execute_lib()
            .await
            .unwrap();
        assert!(result.as_control().unwrap().is_exit());
        assert_eq!(result.value_ref(), &expected);
    }
    for action in ["accept", "reject", "drop"] {
        let result = link(&format!("{action}; return bad;"), &env)
            .await
            .execute_lib()
            .await
            .unwrap();
        assert!(result.as_control().unwrap().is_exit());
        assert_eq!(result.value_ref().as_str(), Some(action));
    }
}

#[tokio::test]
async fn literal_collections_return_fresh_values_for_each_request() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let exec = link(r#"return --from lib {key: [true]};"#, &env).await;
    let first = exec.fork().execute_lib().await.unwrap();
    let first_map = first.value_ref().as_map().unwrap();
    first_map
        .insert("key", CollectionValue::Null)
        .await
        .unwrap();
    let second = exec.fork().execute_lib().await.unwrap();
    let second_map = second.value_ref().as_map().unwrap();
    let items = second_map.get("key").await.unwrap().unwrap();
    assert_eq!(
        items.as_list().unwrap().get(0).await.unwrap(),
        Some(CollectionValue::Bool(true))
    );
}

#[tokio::test]
async fn unlinked_command_keeps_both_error_codes_and_the_original_cause() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let exec = link("accept;", &env).await;
    let cmd = CommandItem::new("unlinked".into(), CommandArgs::new_empty());
    let source = format!("{:?}", cmd.command);
    let ctx = exec.context();
    let inner = ProcessChainError::new(
        ProcessChainErrorCode::RuntimeCommandNotLinked,
        "Command not linked",
        ctx,
    )
    .with_command(&source)
    .with_cause(format!("Command not linked: {cmd:?}"));
    let expected = ProcessChainError::new(
        ProcessChainErrorCode::RuntimeCommandExecute,
        "Failed to execute command expression",
        ctx,
    )
    .with_command(&source)
    .with_cause(inner.to_string());
    let err = BlockExecuter::execute_expression(&Expression::Command(cmd), ctx)
        .await
        .unwrap_err();
    assert_eq!(err, expected.to_string());
}

#[tokio::test]
async fn dynamic_control_values_are_evaluated_on_each_fork() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    for script in [
        "return --from chain $v;",
        "error --from lib $v;",
        "exit $v;",
    ] {
        let exec = link(script, &env).await;
        for expected in [
            CollectionValue::Bool(false),
            CollectionValue::String("42".into()),
        ] {
            let fork = exec.fork();
            fork.global_env()
                .create("v", expected.clone())
                .await
                .unwrap();
            let result = fork.execute_lib().await.unwrap();
            match result.as_control().unwrap() {
                CommandControl::Return(value) if script.starts_with("return") => {
                    assert_eq!(value.level, CommandControlLevel::Chain);
                }
                CommandControl::Error(value) if script.starts_with("error") => {
                    assert_eq!(value.level, CommandControlLevel::Lib);
                }
                CommandControl::Exit(_) if script.starts_with("exit") => {}
                _ => panic!("{script}: {result:?}"),
            }
            assert_eq!(result.value_ref(), &expected, "{script}");
        }
    }
}

#[tokio::test]
async fn empty_sequences_succeed_and_nonempty_ones_keep_the_last_result() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let exec = link("accept;", &env).await;
    let mut block = Block::new("empty");
    for statements in [
        None,
        Some(vec![]),
        Some(vec![Statement::new_expressions(vec![])]),
    ] {
        if let Some(statements) = statements {
            block.lines.push(Line {
                source: String::new(),
                statements,
            });
        }
        let ret = BlockExecuter::run_block("empty", &block, exec.context())
            .await
            .unwrap();
        assert!(ret.is_success());
        assert_eq!(ret.value_ref().as_str(), Some(""));
    }

    for (script, expected) in [
        ("eq 1 2; eq 1 1;", true),
        ("eq 1 1;\neq 1 2;", false),
        ("eq 1 2 || eq 2 2;", true),
        ("eq 1 1 && eq 2 3;", false),
        ("eq 1 2 && reject;", false),
        ("eq 1 1 || reject;", true),
    ] {
        let result = link(script, &env).await.execute_lib().await.unwrap();
        assert_eq!(result.is_success(), expected, "{script}");
        assert_eq!(result.value_ref().as_bool(), Some(expected), "{script}");
    }
}

#[tokio::test]
async fn constant_comparisons_preserve_boolean_result_and_short_circuit() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    for (script, expected) in [
        (r#"eq "1" 1;"#, false),
        (r#"eq --loose "1" 1;"#, true),
        (r#"ne --ignore-case "one" "ONE";"#, false),
        ("ne false null;", true),
        (r#"oneof --loose 1 "0" "1";"#, true),
        (r#"oneof null "null" true;"#, false),
    ] {
        let result = link(script, &env).await.execute_lib().await.unwrap();
        assert_eq!(result.is_success(), expected, "{script}");
        assert_eq!(result.value_ref().as_bool(), Some(expected), "{script}");
    }
}

struct AsyncProbe(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl ExternalCommand for AsyncProbe {
    fn check(&self, _: &CommandArgs) -> Result<(), String> {
        Ok(())
    }

    async fn exec(
        &self,
        _: &Context,
        args: &[CollectionValue],
        _: &CommandArgs,
    ) -> Result<CommandResult, String> {
        self.0.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
        if args[1].as_str() == Some("fail") {
            return Err("probe failed".into());
        }
        Ok(CommandResult::success_with_value(args[1].clone()))
    }
}

#[tokio::test]
async fn async_plugin_is_lazy_and_runs_once_per_nested_call() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let calls = Arc::new(AtomicUsize::new(0));
    env.register_external_command("probe", Arc::new(Box::new(AsyncProbe(calls.clone()))))
        .unwrap();
    let exec = link(
        r#"
        eq 1 2 && probe "fail";
        oneof "first" "first" $(probe "fail") || reject;
        eq $(probe true) true || reject;
        return --from lib $(call probe $value);
    "#,
        &env,
    )
    .await;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    for value in ["first", "second"] {
        let fork = exec.fork();
        fork.global_env()
            .create("value", CollectionValue::String(value.into()))
            .await
            .unwrap();
        let result = fork.execute_lib().await.unwrap();
        assert_eq!(result.value_ref().as_str(), Some(value));
    }
    assert_eq!(calls.load(Ordering::Relaxed), 4);

    let exec = link("eq 1 1;\ncall probe \"fail\";", &env).await;
    let err = exec.execute_lib().await.unwrap_err();
    for fragment in [
        "[PC-RUNTIME-0104] Failed to execute command expression",
        "[PC-RUNTIME-0104] Command execution failed",
        "lib=dispatch chain=main block=entry line=2",
        r#"source=call probe "fail";"#,
        "Failed to execute external command: probe failed",
    ] {
        assert!(err.contains(fragment), "{fragment} missing from {err}");
    }
    assert_eq!(calls.load(Ordering::Relaxed), 5);
}

#[tokio::test]
async fn dynamic_break_runs_once_and_does_not_supply_a_reduce_value() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let calls = Arc::new(AtomicUsize::new(0));
    env.register_external_command("probe", Arc::new(Box::new(AsyncProbe(calls.clone()))))
        .unwrap();
    let exec = link(
        r#"set-create --block items;
           set-add items "a" "b";
           map $items $(break $(probe $__value)) reduce $(return --from lib $__result);"#,
        &env,
    )
    .await;
    for expected in 1..=2 {
        let result = exec.fork().execute_lib().await.unwrap();
        assert!(result.as_control().unwrap().is_return_from_lib());
        // A control result is not a Success/Error substitution in map-reduce.
        assert_eq!(result.value_ref().as_str(), Some(""));
        assert_eq!(calls.load(Ordering::Relaxed), expected);
    }
}

struct ReadyProbe {
    completed: Arc<AtomicUsize>,
    fallback: AsyncProbe,
}

#[async_trait::async_trait]
impl ExternalCommand for ReadyProbe {
    fn check(&self, _: &CommandArgs) -> Result<(), String> {
        Ok(())
    }

    fn try_exec_ready(
        &self,
        _: &Context,
        args: &[CollectionValue],
        origin: &CommandArgs,
    ) -> Option<Result<CommandResult, String>> {
        assert!(origin.is_literal());
        assert_eq!(args.len(), origin.len());
        if args[1].as_str() == Some("wait") {
            return None;
        }
        self.completed.fetch_add(1, Ordering::Relaxed);
        Some(if args[1].as_str() == Some("fail") {
            Err("probe failed".into())
        } else {
            Ok(CommandResult::success_with_value(args[1].clone()))
        })
    }

    async fn exec(
        &self,
        context: &Context,
        args: &[CollectionValue],
        origin: &CommandArgs,
    ) -> Result<CommandResult, String> {
        self.fallback.exec(context, args, origin).await
    }
}

#[tokio::test]
async fn fixed_external_arguments_opt_in_and_fallback_exactly_once() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let completed = Arc::new(AtomicUsize::new(0));
    let fallback = Arc::new(AtomicUsize::new(0));
    env.register_external_command(
        "probe",
        Arc::new(Box::new(ReadyProbe {
            completed: completed.clone(),
            fallback: AsyncProbe(fallback.clone()),
        })),
    )
    .unwrap();
    let exec = link(
        r#"
        eq 1 2 && probe "fail";
        eq $(probe true) true || reject;
        eq $(call probe "wait") "wait" || reject;
        return --from lib $(probe $v);
    "#,
        &env,
    )
    .await;
    assert_eq!(completed.load(Ordering::Relaxed), 0);
    assert_eq!(fallback.load(Ordering::Relaxed), 0);
    for v in ["a", "b"] {
        let fork = exec.fork();
        fork.global_env()
            .create("v", CollectionValue::String(v.into()))
            .await
            .unwrap();
        assert_eq!(fork.execute_lib().await.unwrap().value(), v);
    }
    assert_eq!(completed.load(Ordering::Relaxed), 2);
    assert_eq!(fallback.load(Ordering::Relaxed), 4);

    // The complete command/line/chain diagnostic must be identical.
    let plain = HookPointEnv::new("dispatch", std::env::temp_dir());
    plain
        .register_external_command(
            "probe",
            Arc::new(Box::new(AsyncProbe(Arc::new(AtomicUsize::new(0))))),
        )
        .unwrap();
    let script = "eq 1 1;\ncall probe \"fail\";";
    let expected = link(script, &plain).await.execute_lib().await.unwrap_err();
    let actual = link(script, &env).await.execute_lib().await.unwrap_err();
    assert_eq!(actual, expected);
    assert_eq!(completed.load(Ordering::Relaxed), 3);
    assert_eq!(fallback.load(Ordering::Relaxed), 4);
}
