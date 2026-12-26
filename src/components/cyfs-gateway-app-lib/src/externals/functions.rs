//! Load value-only functions independently of the JS command registry.
use std::path::Path;

use anyhow::{Result, anyhow};
use cyfs_gateway_lib::ProcessChainExternals;
use serde_json::Value;

pub(super) async fn register_pure_functions(
    registry: &ProcessChainExternals,
    base_dir: &Path,
    raw: &Value,
) -> Result<()> {
    if raw.get("function_modules").is_none()
        && raw.get("functions").is_none()
        && raw.get("function_concurrency").is_none()
        && raw.get("function_worker_threads").is_none()
    {
        return Ok(());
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
        let functions = tokio::task::spawn_blocking(move || config.load(&dir)).await??;
        for (name, function) in functions {
            registry
                .add_pure_function(&name, function)
                .map_err(|e| anyhow!("{}", e.msg()))?;
        }
        Ok(())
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
    use cyfs_process_chain_wasm::{ABI, MAX_MODULE_BYTES, WasmExecution, WasmLimits, WasmRuntime};
    use serde::Deserialize;
    use serde_json::Value;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ModuleConfig {
        #[serde(rename = "type")]
        kind: String,
        file: PathBuf,
        abi: String,
        #[serde(default)]
        limits: WasmLimits,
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
    }

    impl Config {
        pub(super) fn parse(raw: &Value) -> Result<Self> {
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

        pub(super) fn load(self, dir: &Path) -> Result<Vec<(String, PureFunctionRef)>> {
            let runtime = match self.worker_threads {
                Some(threads) => WasmRuntime::with_dedicated_workers(self.concurrency, threads)
                    .map_err(|e| anyhow!("function_worker_threads: {e}"))?,
                None => WasmRuntime::new(self.concurrency).map_err(anyhow::Error::msg)?,
            };
            let mut modules = BTreeMap::new();
            for (id, config) in self.modules {
                ensure!(
                    !id.is_empty() && config.kind == "wasm" && config.abi == ABI,
                    "function_modules.{id}: expected a named wasm module with ABI {ABI}"
                );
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
                let module = runtime
                    .load(&bytes, config.limits)
                    .map_err(|e| anyhow!("function_modules.{id} ({}): {e}", path.display()))?;
                modules.insert(id, module);
            }
            self.bindings
                .into_iter()
                .map(|(name, binding)| {
                    let function = modules[&binding.module]
                        .function_with_execution(&binding.export, binding.execution)
                        .map_err(|e| anyhow!("functions.{name} ({}): {e}", binding.module))?;
                    Ok((name, function))
                })
                .collect()
        }
    }
}
