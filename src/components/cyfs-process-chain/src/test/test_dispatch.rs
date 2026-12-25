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
        "[PC-RUNTIME-0104] Command execution failed",
        "lib=dispatch chain=main block=entry line=2",
        r#"source=call probe "fail";"#,
        "Failed to execute external command: probe failed",
    ] {
        assert!(err.contains(fragment), "{fragment} missing from {err}");
    }
    assert_eq!(calls.load(Ordering::Relaxed), 5);
}
