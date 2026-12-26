//! Load value-only functions independently of the JS command registry.
use std::path::Path;

use super::FunctionMetrics;
use anyhow::{Result, anyhow};
use cyfs_gateway_lib::ProcessChainExternals;
use serde_json::Value;

pub(super) async fn register_pure_functions(
    registry: &ProcessChainExternals,
    base_dir: &Path,
    raw: &Value,
) -> Result<FunctionMetrics> {
    if raw.get("function_modules").is_none()
        && raw.get("functions").is_none()
        && raw.get("function_concurrency").is_none()
        && raw.get("function_worker_threads").is_none()
        && raw.get("function_resource_groups").is_none()
    {
        return Ok(FunctionMetrics::default());
    }
    #[cfg(not(feature = "wasm"))]
    {
        let _ = (registry, base_dir);
        Err(anyhow!(
            "configured functions require a gateway built with --features wasm"
        ))
    }
    #[cfg(feature = "wasm")]
    {
        let config = wasm::Config::parse(raw)?;
        let dir = base_dir.to_owned();
        // Compile the whole library off the async executor before attaching its exports.
        let (functions, metrics) = tokio::task::spawn_blocking(move || config.load(&dir)).await??;
        for (name, function) in functions {
            registry
                .add_pure_function(&name, function)
                .map_err(|e| anyhow!("{}", e.msg()))?;
        }
        Ok(metrics)
    }
}

#[cfg(feature = "wasm")]
mod wasm {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::Read;
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result, anyhow, ensure};
    use cyfs_gateway_lib::normalize_config_file_path;
    use cyfs_process_chain::PureFunctionRef;
    use cyfs_process_chain_wasm::{
        ABI, MAX_MODULE_BYTES, WasmExecution, WasmLimits, WasmResourceGroup, WasmRuntime,
    };
    use serde::Deserialize;
    use serde_json::Value;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ModuleConfig {
        #[serde(rename = "type")]
        kind: String,
        file: PathBuf,
        abi: String,
        #[serde(default, deserialize_with = "group_name")]
        resource_group: Option<String>,
        #[serde(default)]
        limits: WasmLimits,
    }

    // Omission chooses the default. An explicitly null group is a config error.
    fn group_name<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Option<String>, D::Error> {
        String::deserialize(d).map(Some)
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Binding {
        module: String,
        export: String,
        #[serde(default)]
        execution: WasmExecution,
    }

    pub(super) struct Config {
        modules: BTreeMap<String, ModuleConfig>,
        bindings: BTreeMap<String, Binding>,
        concurrency: usize,
        worker_threads: Option<usize>,
        groups: BTreeMap<String, WasmResourceGroup>,
    }

    impl Config {
        pub(super) fn parse(raw: &Value) -> Result<Self> {
            let mut groups = BTreeMap::new();
            if let Some(value) = raw.get("function_resource_groups") {
                for (name, group) in value
                    .as_object()
                    .context("invalid function_resource_groups")?
                {
                    ensure!(group.is_object(), "invalid function_resource_groups.{name}");
                    let limits = serde_json::from_value(group.clone())
                        .with_context(|| format!("invalid function_resource_groups.{name}"))?;
                    groups.insert(name.clone(), limits);
                }
            }
            let config = Self {
                modules: serde_json::from_value(raw["function_modules"].clone())
                    .context("invalid or missing function_modules")?,
                bindings: serde_json::from_value(raw["functions"].clone())
                    .context("invalid or missing functions")?,
                concurrency: raw
                    .get("function_concurrency")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .context("invalid function_concurrency")?
                    .unwrap_or(4),
                worker_threads: raw
                    .get("function_worker_threads")
                    .cloned()
                    .map(serde_json::from_value)
                    .transpose()
                    .context("invalid function_worker_threads")?,
                groups,
            };
            for (name, binding) in &config.bindings {
                ensure!(
                    config.modules.contains_key(&binding.module),
                    "functions.{name}: unknown module '{}'",
                    binding.module
                );
                ensure!(!binding.export.is_empty(), "functions.{name}: empty export");
            }
            Ok(config)
        }

        pub(super) fn load(
            self,
            dir: &Path,
        ) -> Result<(Vec<(String, PureFunctionRef)>, super::FunctionMetrics)> {
            let runtime = if !self.groups.is_empty() {
                // A dedicated queue lets us choose the next runnable group.
                let threads = self.worker_threads.unwrap_or(self.concurrency.min(4));
                WasmRuntime::with_resource_groups(self.concurrency, threads, self.groups).map_err(
                    |e| anyhow!("function_resource_groups / function_worker_threads: {e}"),
                )?
            } else if let Some(threads) = self.worker_threads {
                WasmRuntime::with_dedicated_workers(self.concurrency, threads)
                    .map_err(|e| anyhow!("function_worker_threads: {e}"))?
            } else {
                WasmRuntime::new(self.concurrency).map_err(anyhow::Error::msg)?
            };
            let mut modules = BTreeMap::new();
            for (id, config) in self.modules {
                ensure!(
                    !id.is_empty() && config.kind == "wasm" && config.abi == ABI,
                    "function_modules.{id}: expected a named wasm module with ABI {ABI}"
                );
                let scoped = config
                    .resource_group
                    .as_deref()
                    .map(|name| runtime.for_group(name))
                    .transpose()
                    .map_err(|e| anyhow!("function_modules.{id}.resource_group: {e}"))?;
                let path = normalize_config_file_path(config.file, dir);
                let file = File::open(&path)
                    .with_context(|| format!("open function_modules.{id} at {}", path.display()))?;
                ensure!(
                    file.metadata()?.is_file(),
                    "function_modules.{id}: expected a regular file"
                );
                let mut bytes = Vec::new();
                file.take(MAX_MODULE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)?;
                let module = scoped
                    .as_ref()
                    .unwrap_or(&runtime)
                    .load(&bytes, config.limits)
                    .map_err(|e| anyhow!("function_modules.{id} ({}): {e}", path.display()))?;
                modules.insert(id, module);
            }
            let functions = self
                .bindings
                .into_iter()
                .map(|(name, binding)| {
                    let function = modules[&binding.module]
                        .function_with_execution(&binding.export, binding.execution)
                        .map_err(|e| anyhow!("functions.{name} ({}): {e}", binding.module))?;
                    Ok((name, function))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok((
                functions,
                super::FunctionMetrics {
                    wasm: Some(runtime.metrics()),
                },
            ))
        }
    }
}
