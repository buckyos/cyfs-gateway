//! One registry per gateway configuration, shared by startup, reload and debug.
mod functions;
mod js;

#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::{Arc, Weak};

use anyhow::{Context, Result, ensure};
use cyfs_gateway_lib::{ProcessChainExternals, ProcessChainExternalsRef, get_external_commands};
use cyfs_process_chain::ExecutionLimits;
use serde::Deserialize;
use serde_json::Value;

const DEFAULT_WASM_FUNCTION_CALLS: u32 = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BudgetConfig {
    max_function_calls: Value,
}

fn execution_limits(raw: &Value) -> Result<ExecutionLimits> {
    let max_function_calls =
        match raw.get("execution_budget") {
            Some(value) => {
                let budget: BudgetConfig =
                    serde_json::from_value(value.clone()).context("invalid execution_budget")?;
                if budget.max_function_calls == "unlimited" {
                    None
                } else {
                    Some(serde_json::from_value(budget.max_function_calls).context(
                        "execution_budget.max_function_calls must be a u32 or 'unlimited'",
                    )?)
                }
            }
            None => raw
                .get("functions")
                .and_then(Value::as_object)
                .filter(|bindings| !bindings.is_empty())
                .map(|_| DEFAULT_WASM_FUNCTION_CALLS),
        };
    Ok(ExecutionLimits { max_function_calls })
}

// Check the shared namespace before compiling a module or starting a JS worker.
fn validate_names(raw: &Value) -> Result<()> {
    let js = raw.get("js_externals").and_then(Value::as_object);
    let functions = raw.get("functions").and_then(Value::as_object);
    if js.is_none() && functions.is_none() {
        return Ok(());
    }
    if let (Some(js), Some(functions)) = (js, functions) {
        for name in functions.keys() {
            ensure!(
                !js.contains_key(name),
                "functions.{name}: command name already in use by js_externals"
            );
        }
    }
    for (name, _) in get_external_commands(Weak::new()) {
        for (section, commands) in [("functions", functions), ("js_externals", js)] {
            ensure!(
                !commands.is_some_and(|map| map.contains_key(&name)),
                "{section}.{name}: gateway command name already in use"
            );
        }
    }
    Ok(())
}

/// Does not own the registry, compiled code or worker pool.
#[derive(Clone, Default)]
pub(crate) struct FunctionMetrics {
    #[cfg(feature = "wasm")]
    wasm: Option<Arc<cyfs_process_chain_wasm::WasmMetrics>>,
}

impl FunctionMetrics {
    pub(crate) fn snapshot(&self) -> Value {
        #[cfg(feature = "wasm")]
        let wasm = self.wasm.as_ref().map(|metrics| metrics.snapshot());
        #[cfg(not(feature = "wasm"))]
        let wasm = Value::Null;
        serde_json::json!({"version": 1, "wasm": wasm})
    }
}

pub async fn build_externals_from_raw_config(
    base_dir: &Path,
    raw_config: &Value,
) -> Result<ProcessChainExternalsRef> {
    Ok(build_externals_with_metrics(base_dir, raw_config).await?.0)
}

/// Build privately, then publish the complete registry only if all sources succeeded.
pub(crate) async fn build_externals_with_metrics(
    base_dir: &Path,
    raw_config: &Value,
) -> Result<(ProcessChainExternalsRef, FunctionMetrics)> {
    validate_names(raw_config)?;
    let limits = execution_limits(raw_config)?;
    let registry = ProcessChainExternals::new().with_execution_limits(limits);
    let metrics = functions::register_pure_functions(&registry, base_dir, raw_config).await?;
    js::register_js_externals(&registry, base_dir, raw_config.get("js_externals")).await?;
    Ok((Arc::new(registry), metrics))
}
