use super::external::AddCommand;
use crate::*;
use simplelog::*;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static LOGGER_INIT: Once = Once::new();

fn init_test_logger() {
    LOGGER_INIT.call_once(|| {
        TermLogger::init(
            LevelFilter::Info,
            Config::default(),
            TerminalMode::Mixed,
            ColorChoice::Auto,
        )
        .unwrap_or_else(|_| {
            let _ = SimpleLogger::init(LevelFilter::Info, Config::default());
        });
    });
}

fn new_test_data_dir(scope: &str) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system time error: {}", e))?
        .as_nanos();
    let pid = std::process::id();
    let data_dir =
        std::env::temp_dir().join(format!("cyfs-process-chain-{}-{}-{}", scope, pid, ts));
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("create test data dir {:?} failed: {}", data_dir, e))?;
    Ok(data_dir)
}

fn unique_name(prefix: &str) -> Result<String, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system time error: {}", e))?
        .as_nanos();
    Ok(format!("{}_{}_{}", prefix, std::process::id(), ts))
}

#[tokio::test]
async fn test_call_external_namespace_success() -> Result<(), String> {
    init_test_logger();

    let global_cmd = unique_name("ns_global_add")?;
    let local_cmd = unique_name("ns_local_add")?;

    EXTERNAL_COMMAND_FACTORY.register(&global_cmd, Arc::new(Box::new(AddCommand::new())))?;

    let process_chain = format!(
        r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            local global_sum = $(call global::{global_cmd} 1 2);
            local local_sum = $(call local::{local_cmd} 2 3);
            eq $global_sum 3 && eq $local_sum 5 && return --from lib "ok";
            return --from lib "bad";
        ]]>
    </block>
</process_chain>
</root>
"#
    );

    let hook_point = HookPoint::new("test_external_namespace_success");
    hook_point
        .load_process_chain_lib("ns_success_lib", 0, process_chain.as_str())
        .await?;

    let data_dir = new_test_data_dir("test-external-namespace-success")?;
    let hook_point_env = HookPointEnv::new("test-external-namespace-success", data_dir);
    hook_point_env.register_external_command(&local_cmd, Arc::new(Box::new(AddCommand::new())))?;

    let exec = hook_point_env.link_hook_point(&hook_point).await?;
    let ret = exec.execute_lib("ns_success_lib").await?;
    assert_eq!(ret.value(), "ok");

    Ok(())
}

#[tokio::test]
async fn test_call_external_namespace_scope_mismatch() -> Result<(), String> {
    init_test_logger();

    let global_cmd = unique_name("ns_scope_mismatch_add")?;
    EXTERNAL_COMMAND_FACTORY.register(&global_cmd, Arc::new(Box::new(AddCommand::new())))?;

    let process_chain = format!(
        r#"
<root>
<process_chain id="route">
    <block id="entry">
        <![CDATA[
            call local::{global_cmd} 1 2;
        ]]>
    </block>
</process_chain>
</root>
"#
    );

    let hook_point = HookPoint::new("test_external_namespace_scope_mismatch");
    hook_point
        .load_process_chain_lib("ns_scope_mismatch_lib", 0, process_chain.as_str())
        .await?;

    let data_dir = new_test_data_dir("test-external-namespace-scope-mismatch")?;
    let hook_point_env = HookPointEnv::new("test-external-namespace-scope-mismatch", data_dir);
    let err = match hook_point_env.link_hook_point(&hook_point).await {
        Ok(_) => {
            return Err(
                "link_hook_point should fail when local:: command does not exist".to_string(),
            );
        }
        Err(err) => err,
    };
    assert!(
        err.contains("External command 'local::"),
        "unexpected error: {}",
        err
    );

    Ok(())
}

// Exercises the external executor with fixed, mixed and allocating arguments.
// The command mutates its input collections, so reuse across requests is visible.
#[derive(Default)]
struct InspectArguments {
    step: AtomicUsize,
}

#[async_trait::async_trait]
impl ExternalCommand for InspectArguments {
    fn check(&self, _: &CommandArgs) -> Result<(), String> {
        Ok(())
    }

    async fn exec(
        &self,
        _: &Context,
        args: &[CollectionValue],
        source: &CommandArgs,
    ) -> Result<CommandResult, String> {
        assert_eq!(args.len(), source.len());
        assert_eq!(args[0].as_str(), Some("inspect-args"));
        match args[1].as_str().unwrap() {
            "step" => Ok(CommandResult::success_with_string(
                self.step.fetch_add(1, Ordering::Relaxed).to_string(),
            )),
            "ordered" => {
                assert_eq!(args[3].as_bool(), Some(true));
                Ok(CommandResult::success_with_string(format!(
                    "{}{}{}",
                    args[2].as_str().unwrap(),
                    args[4].as_str().unwrap(),
                    args[5].as_str().unwrap()
                )))
            }
            "scalars" => {
                assert_eq!(args[2].as_str(), Some("true"));
                assert_eq!(args[3].as_bool(), Some(true));
                assert!(matches!(
                    args[4],
                    CollectionValue::Number(NumberValue::Int(12))
                ));
                assert!(args[5].is_null());
                assert!(matches!(source[2], CommandArg::StringLiteral(_)));
                Ok(CommandResult::success_with_string("checked"))
            }
            "fresh" => {
                let list = args[2].as_list().unwrap();
                let map = args[3].as_map().unwrap();
                assert_eq!(list.len().await?, 1);
                assert_eq!(map.len().await?, 1);
                list.push(CollectionValue::Null).await?;
                map.insert("extra", CollectionValue::Null).await?;
                Ok(CommandResult::success_with_string("fresh"))
            }
            "wait" => {
                if args[2].as_str() == Some("pause") {
                    std::future::pending::<()>().await;
                }
                Ok(CommandResult::success_with_string(
                    args[2].as_str().unwrap(),
                ))
            }
            _ => panic!("unexpected mode"),
        }
    }
}

async fn argument_executor(script: &str) -> ProcessChainLibExecutor {
    let env = HookPointEnv::new("arguments", std::env::temp_dir());
    env.register_external_command(
        "inspect-args",
        Arc::new(Box::new(InspectArguments::default())),
    )
    .unwrap();
    let hook = HookPoint::new("arguments");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
    );
    hook.load_process_chain_lib("args", 0, &xml).await.unwrap();
    env.link_hook_point(&hook)
        .await
        .unwrap()
        .prepare_exec_lib("args")
        .unwrap()
}

#[tokio::test]
async fn external_arguments_keep_types_and_fresh_collections() {
    for (script, expected) in [
        (
            r#"return --from lib $(call inspect-args scalars "true" true 12 null);"#,
            "checked",
        ),
        (
            r#"return --from lib $(inspect-args fresh ["one"] {k: "v"});"#,
            "fresh",
        ),
    ] {
        let exec = argument_executor(script).await;
        for _ in 0..3 {
            assert_eq!(exec.fork().execute_lib().await.unwrap().value(), expected);
        }
    }
}

#[tokio::test]
async fn cancelling_a_nested_argument_does_not_affect_later_forks() {
    let exec = argument_executor(
        r#"return --from lib $(append "prefix/" $(inspect-args wait $input) "/end");"#,
    )
    .await;
    for value in ["pause", "one", "two"] {
        let fork = exec.fork();
        fork.global_env()
            .create("input", CollectionValue::String(value.into()))
            .await
            .unwrap();
        let mut request = Box::pin(fork.execute_lib());
        if value == "pause" {
            assert!(futures::poll!(request.as_mut()).is_pending());
            drop(request);
        } else {
            assert_eq!(
                request.await.unwrap().value(),
                format!("prefix/{value}/end")
            );
        }
    }
}

#[tokio::test]
async fn mixed_arguments_evaluate_once_in_source_order() {
    // Each substitution advances a counter local to this linked library.
    let exec = argument_executor(
        r#"return --from lib $(inspect-args ordered $(inspect-args step) true $(append "[" $(inspect-args step) "/" $(inspect-args step) "]") $(inspect-args step));"#,
    )
    .await;
    for expected in ["0[1/2]3", "4[5/6]7"] {
        let result = exec.fork().execute_lib().await.unwrap();
        assert_eq!(result.value(), expected);
    }
}
