use super::external::EnvExternalManager;
use crate::collection::*;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use log::{Level, log};

#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
pub enum EnvLevel {
    Global, // Global level environment, used for global settings, used by: export name=value
    #[default]
    Chain, // Chain level environment, used for chain-wide settings, which is default
    Block,  // Block level environment, used for block-specific settings, use by: local name=value
}

impl EnvLevel {
    pub fn as_str(&self) -> &str {
        match self {
            EnvLevel::Global => "global",
            EnvLevel::Chain => "chain",
            EnvLevel::Block => "block",
        }
    }
}

impl FromStr for EnvLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "global" => Ok(EnvLevel::Global),
            "chain" => Ok(EnvLevel::Chain),
            "block" => Ok(EnvLevel::Block),
            _ => Err(format!("Invalid environment level: {}", s)),
        }
    }
}

pub type EnvRef = Arc<Env>;

pub struct Env {
    level: EnvLevel,
    // Most chain and block scopes never get a local binding. The EnvRef
    // already shares this store, so no separate Arc<Box<dyn ...>> is needed.
    values: OnceLock<MemoryMapCollection>,
    parent: Option<EnvRef>,
    external: EnvExternalManager,
    debug_level: Level,
}

impl Env {
    pub fn new(level: EnvLevel, parent: Option<EnvRef>) -> Self {
        Self {
            level,
            values: OnceLock::new(),
            parent,
            external: EnvExternalManager::new(),
            debug_level: Level::Debug,
        }
    }

    pub fn env_external_manager(&self) -> &EnvExternalManager {
        &self.external
    }

    pub fn level(&self) -> EnvLevel {
        self.level
    }

    pub fn parent(&self) -> Option<&EnvRef> {
        self.parent.as_ref()
    }

    pub fn create_child_env(self: &Arc<Self>, level: EnvLevel) -> EnvRef {
        Arc::new(Env::new(level, Some(self.clone())))
    }

    /// Convert LevelFilter to Level for logging
    pub fn log_level(&self) -> Level {
        self.debug_level
    }

    /// Check if the environment contains the given key.
    /// This will first check the local environment, then the external environment if set, and will not check parent environment.
    /// If the key does not exist in the local environment or external environment, it will return false.
    pub async fn contains(&self, key: &str) -> Result<bool, String> {
        if self.contains_local(key).await? {
            return Ok(true);
        }
        if self.external.has_external() {
            return self.external.contains(key).await;
        }
        Ok(false)
    }

    async fn contains_local(&self, key: &str) -> Result<bool, String> {
        match self.values.get() {
            Some(values) => values.contains_key(key).await,
            None => Ok(false),
        }
    }

    /// Hint how many bindings this scope is about to create. A racing writer
    /// or an already initialized scope wins without losing any bindings.
    /// This never reserves in parent scopes and does not limit future growth.
    pub fn init_local_with_capacity(&self, capacity: usize) {
        if capacity > 0 {
            self.values.get_or_init(|| {
                MemoryMapCollection::from_map(OrderedStringMap::with_capacity(capacity))
            });
        }
    }

    // The JS bridge needs the actual request views, including their
    // extensions. Never resolve visitors or consult an external provider
    // just to identify a handle.
    pub(crate) async fn request_views(&self) -> Vec<MapCollectionRef> {
        let Some(values) = self.values.get() else {
            return Vec::new();
        };
        let data = values.data().read().await;
        data.values()
            .filter_map(CollectionValue::as_map)
            .filter(|map| map.is_request_scoped())
            .cloned()
            .collect()
    }

    fn writable_values(&self) -> &MemoryMapCollection {
        self.values.get_or_init(MemoryMapCollection::new)
    }

    /// Register the environment to the given variable visitor manager.
    /// The key must not already exist in the environment.
    pub async fn create(&self, key: &str, value: CollectionValue) -> Result<bool, String> {
        let level = self.log_level();
        let logged = log::log_enabled!(level).then(|| value.clone());
        let ret = self.writable_values().insert_new_value(key, value).await?;
        if let Some(value) = logged {
            if ret {
                log!(level, "Created variable '{}' with value: {}", key, value);
            } else {
                log!(
                    level,
                    "Variable '{}' already exists, skipped value: {}",
                    key,
                    value
                );
            }
        }

        Ok(ret)
    }

    pub async fn set(
        &self,
        key: &str,
        value: CollectionValue,
    ) -> Result<Option<CollectionValue>, String> {
        if self.external.has_external() && !self.contains_local(key).await? {
            // Try to set in external environment if it exists
            let (handled, old_value) = self.external.set(key, &value).await?;
            if handled {
                log!(
                    self.log_level(),
                    "Set variable '{}' in external environment with value: {}",
                    key,
                    value
                );
                return Ok(old_value);
            }
        }

        // If the key does not exist in the local environment or external environment, set in the local environment
        self.writable_values().insert(key, value).await
    }

    pub async fn get(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        let mut scope = self;
        loop {
            if let Some(values) = scope.values.get()
                && let Some(value) = values.get_value(key).await?
            {
                return Ok(Some(value));
            }
            if scope.external.has_external() {
                let (handled, value) = scope.external.get(key).await?;
                // A provider can claim a key even when it returns no value.
                if handled {
                    return Ok(value);
                }
            }
            let Some(parent) = scope.parent.as_deref() else {
                return Ok(None);
            };
            scope = parent;
        }
    }

    pub async fn remove(&self, key: &str) -> Result<Option<CollectionValue>, String> {
        let log_level = self.log_level();
        if let Some(values) = self.values.get()
            && let Some(value) = values.remove(key).await?
        {
            log!(
                log_level,
                "Removed variable '{}' with value: {}",
                key,
                value
            );
            return Ok(Some(value));
        }

        // If there is no external environment, return None directly
        if !self.external.has_external() {
            return Ok(None);
        }

        // If the key does not exist in the local environment, check external environment
        let (handled, old_value) = self.external.remove(key).await?;
        if handled {
            log!(
                log_level,
                "Removed variable '{}' from external environment",
                key
            );
            return Ok(old_value);
        }

        Ok(None)
    }

    pub async fn flush(&self) -> Result<(), String> {
        if let Some(values) = self.values.get() {
            values.flush().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Env, EnvLevel};
    use crate::chain::{EnvExternal, EnvExternalRef};
    use crate::collection::CollectionValue;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};

    #[tokio::test]
    async fn initial_capacity_is_local_and_preserves_bindings() {
        let parent = Arc::new(Env::new(EnvLevel::Global, None));
        let child = parent.create_child_env(EnvLevel::Chain);
        child.init_local_with_capacity(0);
        assert!(child.values.get().is_none());
        child.init_local_with_capacity(11);
        assert!(child.writable_values().data().read().await.capacity() >= 11);
        assert!(parent.values.get().is_none());

        assert!(
            parent
                .create("shared", CollectionValue::Bool(true))
                .await
                .unwrap()
        );
        assert!(child.create("shared", CollectionValue::Null).await.unwrap());
        child.init_local_with_capacity(64);
        assert_eq!(
            child.get("shared").await.unwrap(),
            Some(CollectionValue::Null)
        );
        for i in 0..64 {
            let key = format!("key{i}");
            assert!(child.create(&key, CollectionValue::Null).await.unwrap());
        }
        assert_eq!(
            child.remove("shared").await.unwrap(),
            Some(CollectionValue::Null)
        );
        assert_eq!(
            child.get("shared").await.unwrap(),
            Some(CollectionValue::Bool(true))
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_create_in_a_fresh_env_has_one_winner() {
        let env = Arc::new(Env::new(EnvLevel::Global, None));
        let gate = Arc::new(tokio::sync::Barrier::new(32));
        let mut jobs = tokio::task::JoinSet::new();
        for i in 0..32 {
            let env = env.clone();
            let gate = gate.clone();
            jobs.spawn(async move {
                gate.wait().await;
                if i % 2 == 0 {
                    env.init_local_with_capacity(11);
                }
                let value = CollectionValue::String(i.to_string());
                let first = env.create("shared", value.clone()).await.unwrap();
                assert!(env.create(&format!("key{i}"), value.clone()).await.unwrap());
                (first, value)
            });
        }
        let mut winner = None;
        while let Some(result) = jobs.join_next().await {
            let (first, value) = result.unwrap();
            if first {
                assert!(winner.replace(value).is_none());
            }
        }
        assert_eq!(env.get("shared").await.unwrap().unwrap(), winner.unwrap());
        for i in 0..32 {
            assert_eq!(
                env.get(&format!("key{i}")).await.unwrap(),
                Some(CollectionValue::String(i.to_string()))
            );
        }
    }

    #[tokio::test]
    async fn create_waits_for_the_lock_and_cancellation_leaves_no_entry() {
        let env = Env::new(EnvLevel::Global, None);
        let read = env.writable_values().data().read().await;
        {
            let mut cancelled = std::pin::pin!(env.create("key", CollectionValue::Null));
            assert!(futures::poll!(&mut cancelled).is_pending());
        }
        let mut create = std::pin::pin!(env.create("key", CollectionValue::Bool(true)));
        assert!(futures::poll!(&mut create).is_pending());
        drop(read);
        assert!(create.await.unwrap());
        assert!(!env.create("key", CollectionValue::Null).await.unwrap());
        assert_eq!(
            env.get("key").await.unwrap(),
            Some(CollectionValue::Bool(true))
        );
    }

    #[tokio::test]
    async fn create_rejects_reentrant_writes_during_traversal() {
        use crate::{MapCollection, MapCollectionTraverseCallBack};

        struct TryCreate(Arc<Env>);

        #[async_trait::async_trait]
        impl MapCollectionTraverseCallBack for TryCreate {
            async fn call(&self, _: &str, _: &CollectionValue) -> Result<bool, String> {
                self.0.create("new", CollectionValue::Null).await
            }
        }

        let env = Arc::new(Env::new(EnvLevel::Global, None));
        assert!(env.create("old", CollectionValue::Null).await.unwrap());
        let visit = env
            .writable_values()
            .traverse(Arc::new(Box::new(TryCreate(env.clone()))));
        let result = tokio::time::timeout(std::time::Duration::from_secs(2), visit)
            .await
            .unwrap();
        assert_eq!(
            result.unwrap_err(),
            "Cannot insert new key 'new' during traversal"
        );
        assert!(env.create("new", CollectionValue::Null).await.unwrap());
    }

    #[tokio::test]
    async fn root_control_waits_for_a_writer_and_keeps_its_policy_snapshot() {
        use crate::{
            COMMAND_PARSER_FACTORY, CommandArg, CommandArgs, HookPoint, HookPointEnv,
            MissingVarPolicy,
        };
        let env = HookPointEnv::new("root", std::env::temp_dir());
        let hook = HookPoint::new("root");
        hook.load_process_chain_lib(
            "root", 0,
            r#"<root><process_chain id="main"><block id="entry"><![CDATA[return --from lib $key;]]></block></process_chain></root>"#,
        ).await.unwrap();
        let exec = env
            .link_hook_point(&hook)
            .await
            .unwrap()
            .prepare_exec_lib("root")
            .unwrap();
        let values = env.hook_point_env().writable_values().data();
        let mut guard = values.write().await;
        let mut pending = std::pin::pin!(exec.fork().execute_lib());
        assert!(futures::poll!(&mut pending).is_pending());
        guard.insert("key".into(), CollectionValue::String("new".into()));
        drop(guard);
        assert_eq!(pending.await.unwrap().value(), "new");

        let args = CommandArgs::new(vec![
            CommandArg::Literal("return".into()),
            CommandArg::Var("missing".into()),
        ]);
        let cmd = COMMAND_PARSER_FACTORY
            .get_parser("return")
            .unwrap()
            .parse_origin(env.parser_context(), &args)
            .unwrap();
        let ctx = exec.context();
        ctx.env().set_missing_var_policy(MissingVarPolicy::Strict);
        let guard = values.write().await;
        let mut pending = cmd.exec(ctx);
        assert!(futures::poll!(&mut pending).is_pending());
        ctx.env().set_missing_var_policy(MissingVarPolicy::Lenient);
        drop(guard);
        assert_eq!(
            pending.await.unwrap_err(),
            "Variable 'missing' not found in context"
        );
        assert_eq!(cmd.exec(ctx).await.unwrap().value(), "");
    }

    #[derive(Clone, Default)]
    struct TestExternalEnv {
        values: Arc<RwLock<HashMap<String, CollectionValue>>>,
    }

    impl TestExternalEnv {
        fn with_value(key: &str, value: CollectionValue) -> Self {
            let env = Self::default();
            env.values.write().unwrap().insert(key.to_string(), value);
            env
        }

        fn value(&self, key: &str) -> Option<CollectionValue> {
            self.values.read().unwrap().get(key).cloned()
        }
    }

    #[async_trait::async_trait]
    impl EnvExternal for TestExternalEnv {
        async fn contains(&self, key: &str) -> Result<bool, String> {
            Ok(self.values.read().unwrap().contains_key(key))
        }

        async fn get(&self, key: &str) -> Result<Option<CollectionValue>, String> {
            Ok(self.value(key))
        }

        async fn set(
            &self,
            key: &str,
            value: CollectionValue,
        ) -> Result<Option<CollectionValue>, String> {
            Ok(self.values.write().unwrap().insert(key.to_string(), value))
        }

        async fn remove(&self, key: &str) -> Result<Option<CollectionValue>, String> {
            Ok(self.values.write().unwrap().remove(key))
        }
    }

    fn external_ref(external: TestExternalEnv) -> EnvExternalRef {
        Arc::new(Box::new(external) as Box<dyn EnvExternal>)
    }

    #[tokio::test]
    async fn test_env_set_without_external_replaces_local_value() {
        let env = Env::new(EnvLevel::Block, None);

        assert_eq!(
            env.set("value", CollectionValue::String("first".to_string()))
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            env.set("value", CollectionValue::String("second".to_string()))
                .await
                .unwrap()
                .unwrap()
                .as_str(),
            Some("first")
        );
        assert_eq!(
            env.get("value").await.unwrap().unwrap().as_str(),
            Some("second")
        );
    }

    #[tokio::test]
    async fn test_env_set_updates_external_when_key_exists_only_in_external() {
        let env = Env::new(EnvLevel::Block, None);
        let external =
            TestExternalEnv::with_value("remote", CollectionValue::String("old".to_string()));

        env.env_external_manager()
            .add_external("test", external_ref(external.clone()))
            .await
            .unwrap();

        let old = env
            .set("remote", CollectionValue::String("new".to_string()))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(old.as_str(), Some("old"));
        assert_eq!(external.value("remote").unwrap().as_str(), Some("new"));
        assert_eq!(
            env.get("remote").await.unwrap().unwrap().as_str(),
            Some("new")
        );
    }

    #[tokio::test]
    async fn test_env_get_reads_external_when_key_exists_only_in_external() {
        let env = Env::new(EnvLevel::Block, None);
        let external =
            TestExternalEnv::with_value("remote", CollectionValue::String("value".to_string()));

        env.env_external_manager()
            .add_external("test", external_ref(external))
            .await
            .unwrap();

        assert_eq!(
            env.get("remote").await.unwrap().unwrap().as_str(),
            Some("value")
        );
    }

    #[tokio::test]
    async fn test_env_remove_removes_external_when_key_exists_only_in_external() {
        let env = Env::new(EnvLevel::Block, None);
        let external =
            TestExternalEnv::with_value("remote", CollectionValue::String("old".to_string()));

        env.env_external_manager()
            .add_external("test", external_ref(external.clone()))
            .await
            .unwrap();

        let old = env.remove("remote").await.unwrap().unwrap();

        assert_eq!(old.as_str(), Some("old"));
        assert!(external.value("remote").is_none());
        assert!(env.get("remote").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_env_set_prefers_local_value_over_external() {
        let env = Env::new(EnvLevel::Block, None);
        let external =
            TestExternalEnv::with_value("shared", CollectionValue::String("remote".to_string()));

        env.env_external_manager()
            .add_external("test", external_ref(external.clone()))
            .await
            .unwrap();
        env.create("shared", CollectionValue::String("local".to_string()))
            .await
            .unwrap();

        let old = env
            .set("shared", CollectionValue::String("local-new".to_string()))
            .await
            .unwrap()
            .unwrap();

        assert_eq!(old.as_str(), Some("local"));
        assert_eq!(
            env.get("shared").await.unwrap().unwrap().as_str(),
            Some("local-new")
        );
        assert_eq!(external.value("shared").unwrap().as_str(), Some("remote"));
    }
}
