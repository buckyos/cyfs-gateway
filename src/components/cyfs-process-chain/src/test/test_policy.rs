use crate::*;
use std::sync::Barrier;

const STRICT: ExecutionPolicy = ExecutionPolicy {
    missing_var: MissingVarPolicy::Strict,
    coercion: CoercionPolicy::Strict,
};

#[tokio::test]
async fn policy_snapshots_follow_link_and_scope_boundaries() {
    let env = HookPointEnv::new("policy", std::env::temp_dir());
    let hook = HookPoint::new("policy");
    hook.load_process_chain_lib(
        "routes",
        0,
        r#"<root><process_chain id="main"><block id="entry">
            <![CDATA[return --from lib $absent;]]>
        </block></process_chain></root>"#,
    )
    .await
    .unwrap();

    assert_eq!(env.execution_policy(), ExecutionPolicy::default());
    env.set_execution_policy(STRICT);
    let linked = env.link_hook_point(&hook).await.unwrap();
    let overridden = env
        .link_hook_point_opts(
            &hook,
            LinkHookPointOptions {
                execution_policy: Some(ExecutionPolicy::default()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    env.set_execution_policy(ExecutionPolicy::default());
    assert_eq!(linked.execution_policy(), STRICT);
    assert_eq!(overridden.execution_policy(), ExecutionPolicy::default());
    let exec = linked.prepare_exec_lib("routes").unwrap();
    assert_eq!(exec.context().env().policy(), STRICT);

    for missing_var in [MissingVarPolicy::Lenient, MissingVarPolicy::Strict] {
        for coercion in [
            CoercionPolicy::Legacy,
            CoercionPolicy::Warn,
            CoercionPolicy::Strict,
        ] {
            let policy = ExecutionPolicy {
                missing_var,
                coercion,
            };
            env.set_missing_var_policy(missing_var);
            env.set_coercion_policy(coercion);
            assert_eq!(env.execution_policy(), policy);

            let parent = exec.context().env();
            let shared = parent.clone();
            shared.set_coercion_policy(coercion);
            shared.set_missing_var_policy(missing_var);
            assert_eq!(parent.policy(), policy);
            let fork = exec.fork();
            let block = fork.context().fork_block();
            let chain = fork.context().fork_chain();
            parent.set_policy(ExecutionPolicy::default());
            assert_eq!(fork.context().env().policy(), policy);
            assert_eq!(block.env().missing_var_policy(), missing_var);
            assert_eq!(chain.env().coercion_policy(), coercion);
            block.env().set_policy(STRICT);
            assert_eq!(chain.env().policy(), policy);
            assert_eq!(fork.context().env().policy(), policy);
            let arg = CommandArg::TypedLiteral("true".into(), CollectionValue::Bool(true));
            assert_eq!(
                arg.evaluate_string(&chain).await.is_err(),
                coercion == CoercionPolicy::Strict
            );
            let result = fork.execute_lib().await;
            if missing_var == MissingVarPolicy::Strict {
                assert!(result.unwrap_err().contains("Variable 'absent' not found"));
            } else {
                assert_eq!(result.unwrap().value(), "");
            }
        }
    }
}

#[test]
fn readers_see_complete_policy_snapshots() {
    let env = HookPointEnv::new("policy", std::env::temp_dir());
    let start = Barrier::new(2);
    let default = ExecutionPolicy::default();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for _ in 0..4096 {
                env.set_execution_policy(STRICT);
                env.set_execution_policy(default);
            }
        });
        start.wait();
        for _ in 0..8192 {
            let policy = env.execution_policy();
            assert!(policy == default || policy == STRICT);
        }
    });
}
