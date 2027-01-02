use super::test_dispatch::link;
use crate::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

// Link the exact spelling but evaluate via the public argument API. A manager
// linked without that spelling exercises the lazy parser on the same data.
async fn prepared(env: &HookPointEnv, paths: &[&str]) -> ProcessChainLibExecutor {
    let mut script = String::from("accept;\n");
    for path in paths {
        script.push_str(&format!("return --from lib ${{{path}}};\n"));
    }
    link(&script, env).await
}

async fn read(exec: &ProcessChainLibExecutor, path: &str) -> Result<CollectionValue, String> {
    CommandArg::Var(path.into()).evaluate(exec.context()).await
}

#[tokio::test]
async fn dot_missing_reports_the_same_prefix_as_lazy_lookup() -> Result<(), String> {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let req = MemoryMapCollection::new_ref();
    req.insert("meta", CollectionValue::Map(MemoryMapCollection::new_ref()))
        .await?;
    env.hook_point_env()
        .create("REQ", CollectionValue::Map(req))
        .await?;
    // A missing intermediate is detected when attempting the next access.
    let paths = ["NONE.x.y", "REQ.absent.x.y", "REQ.meta.absent"];
    let linked = prepared(&env, &paths).await;
    let lazy = prepared(&env, &[]).await;
    for exec in [&linked, &lazy] {
        for (path, prefix) in paths
            .into_iter()
            .zip(["NONE.x", "REQ.absent.x", "REQ.meta.absent"])
        {
            exec.context()
                .env()
                .set_missing_var_policy(MissingVarPolicy::Strict);
            assert_eq!(
                read(exec, path).await.unwrap_err(),
                format!("Variable '{prefix}' not found in context")
            );
            exec.context()
                .env()
                .set_missing_var_policy(MissingVarPolicy::Lenient);
            assert_eq!(
                read(exec, path).await?,
                CollectionValue::String(String::new())
            );
        }
    }
    let failing = link("return --from lib $REQ.absent.x.y;", &env).await;
    failing
        .context()
        .env()
        .set_missing_var_policy(MissingVarPolicy::Strict);
    let err = failing.execute_lib().await.unwrap_err();
    for part in [
        "Variable 'REQ.absent.x' not found in context",
        "lib=dispatch chain=main block=entry line=1",
        "source=return --from lib $REQ.absent.x.y;",
    ] {
        assert!(err.contains(part), "{err}");
    }
    Ok(())
}

#[tokio::test]
async fn dot_collections_keep_types_indices_and_errors() -> Result<(), String> {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    env.set_missing_var_policy(MissingVarPolicy::Strict);
    let req = MemoryMapCollection::new_ref();
    req.insert("01", CollectionValue::Bool(true)).await?;
    req.insert("null", CollectionValue::Null).await?;
    req.insert("a-b", CollectionValue::String("value".into()))
        .await?;
    let list = MemoryListCollection::new_ref();
    list.push(CollectionValue::Null).await?;
    list.push(CollectionValue::Bool(false)).await?;
    req.insert("list", CollectionValue::List(list)).await?;
    let set = MemorySetCollection::new_ref();
    set.insert("admin").await?;
    req.insert("set", CollectionValue::Set(set)).await?;
    let multi = MemoryMultiMapCollection::new();
    multi.insert("colors", "red").await?;
    req.insert(
        "multi",
        CollectionValue::MultiMap(Arc::new(Box::new(multi))),
    )
    .await?;
    env.hook_point_env()
        .create("REQ", CollectionValue::Map(req))
        .await?;

    let values = [
        ("REQ.01", CollectionValue::Bool(true)),
        ("REQ.null", CollectionValue::Null),
        ("REQ.a-b", CollectionValue::String("value".into())),
        ("REQ.list.01", CollectionValue::Bool(false)),
        ("REQ.set.admin", CollectionValue::String("admin".into())),
    ];
    let errors = [
        (
            "REQ.list.bad",
            "Invalid list index 'bad' while resolving 'list'",
        ),
        ("REQ.list.99", "Variable 'REQ.list.99' not found"),
        ("REQ.set.root", "Variable 'REQ.set.root' not found"),
        ("REQ.set.admin.x", "Expected a map at 'set', found: [Set]"),
        (
            "REQ.multi.colors.x",
            "Expected a map at 'multi', found: [MultiMap]",
        ),
        ("REQ.null.x", "Expected a map at 'null', found: null"),
    ];
    let mut paths: Vec<_> = values
        .iter()
        .map(|v| v.0)
        .chain(errors.iter().map(|v| v.0))
        .collect();
    paths.push("REQ.multi.colors");
    let linked = prepared(&env, &paths).await;
    let lazy = prepared(&env, &[]).await;
    for exec in [&linked, &lazy] {
        for (path, expected) in &values {
            assert_eq!(read(exec, path).await?, *expected, "{path}");
        }
        let colors = read(exec, "REQ.multi.colors").await?;
        assert!(colors.as_set().unwrap().contains("red").await?);
    }
    for (path, prefix) in errors {
        let err = read(&linked, path).await.unwrap_err();
        assert!(err.starts_with(prefix), "{path}: {err}");
        assert_eq!(err, read(&lazy, path).await.unwrap_err());
    }
    Ok(())
}

struct PendingRoot(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl VariableVisitor for PendingRoot {
    async fn get(&self, id: &str) -> Result<CollectionValue, String> {
        assert_eq!(id, "REQ");
        let call = self.0.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
        if call == 1 {
            return Err("provider unavailable".into());
        }
        Ok(CollectionValue::Map(MemoryMapCollection::new_ref()))
    }

    async fn set(&self, _: &str, _: CollectionValue) -> Result<Option<CollectionValue>, String> {
        unreachable!()
    }
}

#[tokio::test]
async fn dot_root_awaits_once_and_snapshots_missing_policy() -> Result<(), String> {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let calls = Arc::new(AtomicUsize::new(0));
    env.hook_point_env()
        .create(
            "REQ",
            CollectionValue::Visitor(Arc::new(Box::new(PendingRoot(calls.clone())))),
        )
        .await?;
    let exec = prepared(&env, &["REQ.host"]).await;
    let ctx = exec.context();
    ctx.env().set_missing_var_policy(MissingVarPolicy::Strict);
    let mut pending = std::pin::pin!(read(&exec, "REQ.host"));
    assert!(futures::poll!(&mut pending).is_pending());
    ctx.env().set_missing_var_policy(MissingVarPolicy::Lenient);
    assert_eq!(
        pending.await.unwrap_err(),
        "Variable 'REQ.host' not found in context"
    );
    assert_eq!(
        read(&exec, "REQ.host").await.unwrap_err(),
        "provider unavailable"
    );
    assert_eq!(
        read(&exec, "REQ.host").await?,
        CollectionValue::String(String::new())
    );
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dot_path_resolves_current_scope_in_concurrent_forks() {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    let exec = link("return --from lib $REQ.meta.host;", &env).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..32 {
        let fork = exec.fork();
        tasks.spawn(async move {
            for level in [EnvLevel::Global, EnvLevel::Chain, EnvLevel::Block] {
                let req = MemoryMapCollection::new_ref();
                let meta = MemoryMapCollection::new_ref();
                let value = CollectionValue::String(format!("{i}-{level:?}"));
                meta.insert("host", value.clone()).await.unwrap();
                req.insert("meta", CollectionValue::Map(meta.clone()))
                    .await
                    .unwrap();
                fork.context()
                    .env()
                    .set("REQ", CollectionValue::Map(req), Some(level))
                    .await
                    .unwrap();
                assert_eq!(read(&fork, "REQ.meta.host").await.unwrap(), value);
                meta.insert("host", CollectionValue::Null).await.unwrap();
                assert_eq!(
                    read(&fork, "REQ.meta.host").await.unwrap(),
                    CollectionValue::Null
                );
            }
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn dot_fallback_keeps_optional_and_dynamic_evaluation_order() -> Result<(), String> {
    let env = HookPointEnv::new("dispatch", std::env::temp_dir());
    env.set_missing_var_policy(MissingVarPolicy::Strict);
    let req = MemoryMapCollection::new_ref();
    req.insert("a.b", CollectionValue::Bool(false)).await?;
    req.insert("scalar", CollectionValue::Bool(true)).await?;
    env.hook_point_env()
        .create("REQ", CollectionValue::Map(req))
        .await?;
    let exec = prepared(&env, &["REQ.absent", "REQ.scalar", "REQ.a.b"]).await;
    for name in [r"REQ.a\.b", r#"REQ["a.b"]"#] {
        assert_eq!(read(&exec, name).await?, CollectionValue::Bool(false));
    }
    assert_eq!(
        read(&exec, "REQ.absent?.x").await?,
        CollectionValue::String(String::new())
    );
    assert_eq!(
        read(&exec, "REQ.scalar?.x.tail").await?,
        CollectionValue::String(String::new())
    );
    assert_eq!(
        read(&exec, "REQ.absent??$REQ.scalar").await?,
        CollectionValue::Bool(true)
    );
    // A failed lookup still resolves the next subscript; a failed optional
    // access to a scalar has already terminated the traversal.
    assert_eq!(
        read(&exec, "REQ.absent[$missing]").await.unwrap_err(),
        "Dynamic segment variable 'missing' not found while resolving 'REQ.absent[$missing]'"
    );
    assert_eq!(
        read(&exec, "REQ.scalar?.x[$missing]").await?,
        CollectionValue::String(String::new())
    );
    Ok(())
}
