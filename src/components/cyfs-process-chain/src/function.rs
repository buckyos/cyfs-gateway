//! Value-only extension boundary. No runtime, request or collection handles cross it.
use std::sync::Arc;

use crate::{
    COMMAND_PARSER_FACTORY, CollectionValue, CommandArgs, CommandResult, Context, ExternalCommand,
    ExternalCommandFactory, ExternalCommandRef, FunctionError, FunctionErrorKind, HookPointEnv,
    MemoryListCollection, MemoryMapCollection, NumberValue, OrderedStringMap,
};

pub const MAX_FUNCTION_DEPTH: usize = 16;
pub const MAX_FUNCTION_VALUES: usize = 4096;
pub const MAX_FUNCTION_BYTES: usize = 64 * 1024;

/// An owned tree. This is deliberately separate from the DSL and its persistence format.
#[derive(Debug, Clone, PartialEq)]
pub enum FunctionValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    List(Vec<FunctionValue>),
    Map(OrderedStringMap<FunctionValue>),
}

impl From<FunctionValue> for CollectionValue {
    fn from(value: FunctionValue) -> Self {
        match value {
            FunctionValue::Null => Self::Null,
            FunctionValue::Bool(v) => Self::Bool(v),
            FunctionValue::Int(v) => Self::Number(NumberValue::Int(v)),
            FunctionValue::Float(v) => Self::Number(NumberValue::Float(v)),
            FunctionValue::String(v) => Self::String(v),
            FunctionValue::List(v) => Self::List(Arc::new(Box::new(
                MemoryListCollection::from_list(v.into_iter().map(Self::from).collect()),
            ))),
            FunctionValue::Map(v) => Self::Map(Arc::new(Box::new(MemoryMapCollection::from_map(
                v.into_iter().map(|(k, v)| (k, Self::from(v))).collect(),
            )))),
        }
    }
}

/// A function may report a business error but cannot return a chain control action.
#[derive(Debug, PartialEq)]
pub enum FunctionResult {
    Success(FunctionValue),
    Error(FunctionValue),
}

#[async_trait::async_trait]
pub trait PureFunction: Send + Sync {
    /// Optional link-time validation. The command name is excluded.
    fn check_arity(&self, _count: usize) -> Result<(), String> {
        Ok(())
    }

    /// The outer error denotes a runtime failure. Success(false) is a normal value.
    async fn invoke(&self, args: Vec<FunctionValue>) -> Result<FunctionResult, String>;

    /// Hosts can opt into typed failures without changing existing implementations.
    async fn invoke_classified(
        &self,
        args: Vec<FunctionValue>,
    ) -> Result<FunctionResult, FunctionError> {
        self.invoke(args)
            .await
            .map_err(|message| FunctionError::new(FunctionErrorKind::Runtime, message))
    }
}

pub type PureFunctionRef = Arc<dyn PureFunction>;

struct Snapshot {
    values_left: usize,
    bytes_left: usize,
}

impl Snapshot {
    fn charge_bytes(&mut self, n: usize) -> Result<(), String> {
        self.bytes_left = self
            .bytes_left
            .checked_sub(n)
            .ok_or("function input too large")?;
        Ok(())
    }

    #[async_recursion::async_recursion]
    async fn copy(
        &mut self,
        value: &CollectionValue,
        depth: usize,
    ) -> Result<FunctionValue, String> {
        if depth > MAX_FUNCTION_DEPTH {
            return Err("function input exceeds maximum depth (possibly cyclic)".into());
        }
        self.values_left = self
            .values_left
            .checked_sub(1)
            .ok_or("too many function values")?;
        Ok(match value {
            CollectionValue::Null => FunctionValue::Null,
            CollectionValue::Bool(v) => FunctionValue::Bool(*v),
            CollectionValue::Number(NumberValue::Int(v)) => FunctionValue::Int(*v),
            CollectionValue::Number(NumberValue::Float(v)) if v.is_finite() => {
                FunctionValue::Float(*v)
            }
            CollectionValue::String(s) => {
                self.charge_bytes(s.len())?;
                FunctionValue::String(s.clone())
            }
            CollectionValue::List(list) if list.supports_value_snapshot() => {
                if list.len().await? > self.values_left {
                    return Err("function list too large".into());
                }
                let mut result = Vec::new();
                for item in list.dump().await? {
                    result.push(self.copy(&item, depth + 1).await?);
                }
                FunctionValue::List(result)
            }
            CollectionValue::Map(map) if map.supports_value_snapshot() => {
                if map.len().await? > self.values_left {
                    return Err("function map too large".into());
                }
                let mut result = OrderedStringMap::new();
                for (key, item) in map.dump().await? {
                    self.charge_bytes(key.len())?;
                    result.insert(key, self.copy(&item, depth + 1).await?);
                }
                FunctionValue::Map(result)
            }
            _ => {
                return Err(format!(
                    "unsupported pure function input: {}",
                    value.get_type()
                ));
            }
        })
    }
}

struct PureFunctionCommand(PureFunctionRef);

#[async_trait::async_trait]
impl ExternalCommand for PureFunctionCommand {
    fn check(&self, args: &CommandArgs) -> Result<(), String> {
        self.0.check_arity(args.len().saturating_sub(1))
    }

    async fn exec(
        &self,
        context: &Context,
        args: &[CollectionValue],
        _origin: &CommandArgs,
    ) -> Result<CommandResult, String> {
        // Only an outer Err aborts the executor. DSL fallbacks and match-result
        // operate on business values and never set this per-execution field.
        let failure = |kind, message| {
            context.current_pointer().set_function_failure(kind);
            message
        };
        context
            .budget()
            .charge_function_call()
            .map_err(|e| failure(FunctionErrorKind::CallBudget, e))?;
        let args = args.get(1..).ok_or("missing function name")?;
        let mut snapshot = Snapshot {
            values_left: MAX_FUNCTION_VALUES,
            bytes_left: MAX_FUNCTION_BYTES,
        };
        let mut values = Vec::new();
        for arg in args {
            values.push(
                snapshot
                    .copy(arg, 0)
                    .await
                    .map_err(|e| failure(FunctionErrorKind::InvalidInput, e))?,
            );
        }
        Ok(
            match self
                .0
                .invoke_classified(values)
                .await
                .map_err(|e| failure(e.kind, e.message))?
            {
                FunctionResult::Success(value) => CommandResult::Success(value.into()),
                FunctionResult::Error(value) => CommandResult::Error(value.into()),
            },
        )
    }
}

fn command(name: &str, function: PureFunctionRef) -> Result<ExternalCommandRef, String> {
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        || COMMAND_PARSER_FACTORY.get_parser(name).is_some()
    {
        return Err(format!("invalid or reserved pure function name '{name}'"));
    }
    Ok(Arc::new(Box::new(PureFunctionCommand(function))))
}

impl HookPointEnv {
    pub fn register_pure_function(
        &self,
        name: &str,
        function: PureFunctionRef,
    ) -> Result<(), String> {
        self.register_external_command(name, command(name, function)?)
    }
}

impl ExternalCommandFactory {
    pub fn register_pure_function(
        &self,
        name: &str,
        function: PureFunctionRef,
    ) -> Result<(), String> {
        self.register(name, command(name, function)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecutionLimits, HookPoint, MemorySetCollection};

    struct Identity;

    #[async_trait::async_trait]
    impl PureFunction for Identity {
        fn check_arity(&self, count: usize) -> Result<(), String> {
            (count == 1)
                .then_some(())
                .ok_or_else(|| "expected one argument".into())
        }

        async fn invoke(&self, mut args: Vec<FunctionValue>) -> Result<FunctionResult, String> {
            Ok(FunctionResult::Success(args.remove(0)))
        }
    }

    #[tokio::test]
    async fn native_pure_function_links_without_wasm() {
        let env = HookPointEnv::new("test", Default::default());
        env.register_pure_function("identity", Arc::new(Identity))
            .unwrap();
        for (body, valid) in [
            ("return --from lib $(identity $(call identity 42));", true),
            ("identity 1 2;", false),
        ] {
            let point = HookPoint::new("test");
            let xml = format!(
                r#"<root><process_chain id="main"><block id="entry">{body}</block></process_chain></root>"#
            );
            point.load_process_chain_lib("lib", 0, &xml).await.unwrap();
            let linked = env.link_hook_point(&point).await;
            if valid {
                let result = linked.unwrap().execute_lib("lib").await.unwrap();
                assert!(matches!(
                    result.value_ref(),
                    CollectionValue::Number(NumberValue::Int(42))
                ));
            } else {
                assert!(linked.is_err());
            }
        }
    }

    #[tokio::test]
    async fn map_over_native_functions_is_unlimited_unless_requested() {
        let env = HookPointEnv::new("test", Default::default());
        env.register_pure_function("identity", Arc::new(Identity))
            .unwrap();
        let point = HookPoint::new("test");
        let entries = (0..32)
            .map(|n| format!(r#"map-add routes "k{n}" "v{n}";"#))
            .collect::<String>();
        let xml = format!(
            r#"<root><process_chain id="main"><block id="entry"><![CDATA[
                map-create --block routes;
                {entries}
                return --from lib $(map $routes $(identity $__value));
            ]]></block></process_chain></root>"#
        );
        point.load_process_chain_lib("lib", 0, &xml).await.unwrap();
        let hook = env.link_hook_point(&point).await.unwrap();
        assert_eq!(hook.execute_lib("lib").await.unwrap().value(), "v31");
        let exec = hook
            .prepare_exec_lib("lib")
            .unwrap()
            .with_execution_limits(ExecutionLimits {
                max_function_calls: Some(31),
            });
        assert!(
            exec.execute_lib()
                .await
                .unwrap_err()
                .contains("function call limit (31)")
        );
    }

    #[tokio::test]
    async fn child_calls_share_one_budget_and_independent_executions_reset_it() {
        let point = HookPoint::new("test");
        let xml = r#"<root>
            <process_chain id="main" priority="1"><block id="entry"><![CDATA[
                identity "a";
                return --from lib $(invoke --chain child);
            ]]></block></process_chain>
            <process_chain id="child" priority="2"><block id="worker"><![CDATA[
                return --from chain $(identity "b");
            ]]></block></process_chain>
        </root>"#;
        point.load_process_chain_lib("lib", 0, xml).await.unwrap();
        let env =
            HookPointEnv::new("test", Default::default()).with_execution_limits(ExecutionLimits {
                max_function_calls: Some(2),
            });
        env.register_pure_function("identity", Arc::new(Identity))
            .unwrap();
        let hook = env.link_hook_point(&point).await.unwrap();
        let exec = hook.prepare_exec_lib("lib").unwrap();
        let budget = exec.context().budget().clone();
        let fork = exec.fork();
        assert_eq!(exec.execute_lib().await.unwrap().value(), "b");
        assert_eq!(budget.remaining_function_calls(), Some(0));
        assert_eq!(fork.context().budget().remaining_function_calls(), Some(2));
        assert_eq!(fork.execute_lib().await.unwrap().value(), "b");
        assert_eq!(hook.execute_lib("lib").await.unwrap().value(), "b");
        let limited =
            hook.prepare_exec_lib("lib")
                .unwrap()
                .with_execution_limits(ExecutionLimits {
                    max_function_calls: Some(1),
                });
        assert!(
            limited
                .execute_lib()
                .await
                .unwrap_err()
                .contains("function call limit (1)")
        );
    }

    #[tokio::test]
    async fn snapshot_detaches_collections_and_rejects_cycles_and_handles() {
        let mut snapshot = Snapshot {
            values_left: MAX_FUNCTION_VALUES,
            bytes_left: MAX_FUNCTION_BYTES,
        };
        let list = MemoryListCollection::new_ref();
        list.push(CollectionValue::Bool(false)).await.unwrap();
        let map = MemoryMapCollection::new_ref();
        map.insert("items", CollectionValue::List(list.clone()))
            .await
            .unwrap();
        let arg = CollectionValue::Map(map.clone());
        let copy = snapshot.copy(&arg, 0).await.unwrap();
        list.clear().await.unwrap();
        let CollectionValue::Map(result) = CollectionValue::from(copy) else {
            panic!()
        };
        let CollectionValue::List(items) = result.get("items").await.unwrap().unwrap() else {
            panic!()
        };
        assert!(matches!(
            items.get(0).await.unwrap(),
            Some(CollectionValue::Bool(false))
        ));
        map.insert("self", arg.clone()).await.unwrap();
        assert!(snapshot.copy(&arg, 0).await.is_err());
        map.remove("self").await.unwrap();
        for value in [
            CollectionValue::Any(Arc::new(42)),
            CollectionValue::Set(MemorySetCollection::new_ref()),
            CollectionValue::String("x".repeat(MAX_FUNCTION_BYTES + 1)),
        ] {
            assert!(snapshot.copy(&value, 0).await.is_err());
        }
    }
}
