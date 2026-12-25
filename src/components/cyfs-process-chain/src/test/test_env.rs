use super::external::AddCommand;
use crate::*;
use simplelog::*;
use std::sync::Arc;

const PROCESS_CHAIN_LIB1: &str = r#"
<process_chain_lib id="test_env" priority="100">
    <process_chain id="chain1">
        <block id="block1">
            <![CDATA[
                echo $static_var_1;
            ]]>
        </block>
        <block id="block2">
            <![CDATA[
                echo $static_var_1;
            ]]>
        </block>
    </process_chain>
    <process_chain id="chain2">
        <block id="block3">
            <![CDATA[
                static_var_1="modified_in_chain2_block3";
            ]]>
        </block>
        <block id="block4">
            <![CDATA[
            ]]>
        </block>
    </process_chain>
</process_chain_lib>
"#;

#[tokio::test]
async fn test_env() {
    TermLogger::init(
        LevelFilter::Info,
        Config::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    )
    .unwrap_or_else(|_| {
        // If TermLogger is not available (e.g., in some environments), fall back to SimpleLogger
        let _ = SimpleLogger::init(LevelFilter::Info, Config::default());
    });

    // Register the add command in the external command factory for global scope
    EXTERNAL_COMMAND_FACTORY
        .register("add", Arc::new(Box::new(AddCommand::new())))
        .unwrap();

    // Create a hook point environment to execute the target hook point
    let data_dir = std::env::temp_dir().join("cyfs-process-chain-test-env");
    std::fs::create_dir_all(&data_dir).unwrap();
    let hook_point_env = HookPointEnv::new("test_env", data_dir);

    // Register the add_2 command in the hook point environment only
    hook_point_env
        .register_external_command("add_2", Arc::new(Box::new(AddCommand::new())))
        .unwrap();

    // Set some static variables in the hook point environment
    hook_point_env
        .hook_point_env()
        .set(
            "static_var_1",
            CollectionValue::String("static1".to_string()),
        )
        .await
        .unwrap();

    // Create a hook point
    let hook_point = HookPoint::new("test_env_hook_point");
    hook_point
        .load_process_chain_lib("test_env_lib1", 0, PROCESS_CHAIN_LIB1)
        .await
        .unwrap();

    // Link the hook point with the hook point environment and get the executor
    let exec = hook_point_env.link_hook_point(&hook_point).await.unwrap();

    // There are two ways to execute the process chain lib in the hook point environment
    // First way: prepare the lib executor and execute it in a loop
    {
        let lib_exec = exec.prepare_exec_lib("test_env_lib1").unwrap();

        for _ in 0..10 {
            let exec = lib_exec.fork();

            // The executor's global env is different from the hook point env
            // And shared between all lib/chains in this 'exec' executor item
            exec.global_env()
                .set(
                    "static_var_1",
                    CollectionValue::String("overridden_in_exec".to_string()),
                )
                .await
                .unwrap();

            exec.execute_lib().await.unwrap();
        }
    }

    // Second way: directly execute the lib in a loop
    // The execute_lib will create a new executor each time
    {
        for _ in 0..10 {
            exec.execute_lib("test_env_lib1").await.unwrap();
        }
    }
}

// This provider owns "hidden" even when it has no value. A parent lookup
// must stop there and must propagate provider errors unchanged.
pub(super) struct ShadowingProvider;

#[async_trait::async_trait]
impl EnvExternal for ShadowingProvider {
    async fn contains(&self, key: &str) -> Result<bool, String> {
        Ok(matches!(key, "hidden" | "broken"))
    }

    async fn get(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        match key {
            "hidden" => Ok(None),
            _ => Err("provider failed".into()),
        }
    }

    async fn set(&self, _: &str, _: CollectionValue) -> Result<Option<CollectionValue>, String> {
        unreachable!()
    }

    async fn remove(&self, _: &str) -> Result<Option<CollectionValue>, String> {
        unreachable!()
    }
}

#[tokio::test]
async fn empty_scopes_obey_provider_shadowing_and_parent_order() -> Result<(), String> {
    let parent = Arc::new(Env::new(EnvLevel::Global, None));
    for key in ["hidden", "broken", "visible"] {
        assert!(
            parent
                .create(key, CollectionValue::String("parent".into()))
                .await?
        );
    }
    let chain = parent.create_child_env(EnvLevel::Chain);
    let mut child = chain.clone();
    for _ in 0..16 {
        child = child.create_child_env(EnvLevel::Block);
    }
    assert!(!child.contains("visible").await?);
    assert!(child.remove("visible").await?.is_none());
    child.flush().await?;
    assert_eq!(
        child.get("visible").await?.unwrap().as_str(),
        Some("parent")
    );

    chain
        .env_external_manager()
        .add_external("mask", Arc::new(Box::new(ShadowingProvider)))
        .await?;
    assert!(child.get("hidden").await?.is_none());
    assert_eq!(child.get("broken").await.unwrap_err(), "provider failed");
    assert!(chain.create("hidden", CollectionValue::Null).await?);
    assert!(child.get("hidden").await?.unwrap().is_null());
    assert!(chain.remove("hidden").await?.unwrap().is_null());
    assert!(child.get("hidden").await?.is_none());
    chain.env_external_manager().remove_external("mask").await?;
    assert_eq!(child.get("hidden").await?.unwrap().as_str(), Some("parent"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_first_writes_share_one_store() {
    let env = Arc::new(Env::new(EnvLevel::Block, None));
    let start = Arc::new(tokio::sync::Barrier::new(16));
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..16 {
        let env = env.clone();
        let start = start.clone();
        tasks.spawn(async move {
            start.wait().await;
            let won = env
                .create("shared", CollectionValue::String(i.to_string()))
                .await
                .unwrap();
            assert!(
                env.create(&format!("key{i}"), CollectionValue::Null)
                    .await
                    .unwrap()
            );
            (won, i)
        });
    }
    let mut winners = Vec::new();
    while let Some(task) = tasks.join_next().await {
        let (won, i) = task.unwrap();
        if won {
            winners.push(i.to_string());
        }
        assert!(env.contains(&format!("key{i}")).await.unwrap());
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(
        env.get("shared").await.unwrap().unwrap().as_str(),
        Some(winners[0].as_str())
    );
}

struct ReentrantVisitor(std::sync::Weak<Env>);

#[async_trait::async_trait]
impl VariableVisitor for ReentrantVisitor {
    async fn get(&self, _: &str) -> Result<CollectionValue, String> {
        let env = self.0.upgrade().unwrap();
        env.set("touched", CollectionValue::Bool(true)).await?;
        Ok(CollectionValue::String("resolved".into()))
    }

    async fn set(
        &self,
        _: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        let env = self.0.upgrade().unwrap();
        env.set("touched", value).await
    }
}

#[tokio::test]
async fn visitors_can_reenter_the_same_scope_without_holding_a_map_lock() {
    let env = Arc::new(Env::new(EnvLevel::Block, None));
    let visitor = ReentrantVisitor(Arc::downgrade(&env));
    env.create(
        "alias",
        CollectionValue::Visitor(Arc::new(Box::new(visitor))),
    )
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        assert_eq!(
            env.get("alias").await.unwrap().unwrap().as_str(),
            Some("resolved")
        );
        assert_eq!(
            env.set("alias", CollectionValue::Bool(false))
                .await
                .unwrap()
                .unwrap()
                .as_bool(),
            Some(true)
        );
        assert_eq!(
            env.get("touched").await.unwrap().unwrap().as_bool(),
            Some(false)
        );
        assert!(
            env.remove("alias")
                .await
                .unwrap()
                .unwrap()
                .as_visitor()
                .is_some()
        );
    })
    .await
    .expect("visitor blocked on its own environment");
}
