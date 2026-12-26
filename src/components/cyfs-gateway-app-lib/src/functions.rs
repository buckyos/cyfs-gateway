//! Shared by startup, reload and the offline process-chain debugger.
use std::path::Path;

use anyhow::{Result, anyhow};
use cyfs_gateway_lib::ProcessChainExternals;
use serde_json::Value;

pub(crate) async fn register_functions(
    manager: &ProcessChainExternals,
    base_dir: &Path,
    raw: &Value,
) -> Result<()> {
    if raw.get("function_modules").is_none()
        && raw.get("functions").is_none()
        && raw.get("function_concurrency").is_none()
    {
        return Ok(());
    }
    #[cfg(not(feature = "wasm"))]
    {
        let _ = (manager, base_dir);
        Err(anyhow!(
            "configured functions require a gateway built with --features wasm"
        ))
    }
    #[cfg(feature = "wasm")]
    {
        let config = wasm::Config::parse(raw)?;
        let dir = base_dir.to_owned();
        // Build a fresh registry before publishing any new chains. Existing forks
        // keep their own command references until they finish.
        let functions = tokio::task::spawn_blocking(move || config.load(&dir)).await??;
        for (name, function) in functions {
            manager
                .add_pure_function(&name, function)
                .map_err(|e| anyhow!("{}", e.msg()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn no_configuration_registers_nothing() {
        let manager = ProcessChainExternals::new();
        register_functions(&manager, Path::new("."), &json!({}))
            .await
            .unwrap();
        assert!(manager.get_external_commands().is_empty());
    }

    #[cfg(not(feature = "wasm"))]
    #[tokio::test]
    async fn disabled_feature_reports_unsupported_configuration() {
        let err = register_functions(
            &ProcessChainExternals::new(),
            Path::new("."),
            &json!({
                "function_modules": {"lib": {"type": "wasm"}}
            }),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("--features wasm"));
    }

    #[cfg(feature = "wasm")]
    #[tokio::test]
    async fn rejects_invalid_configs_and_command_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (func (export "pc_alloc") (param i32) (result i32) i32.const 64)
            (func (export "f") (param i32 i32) (result i64) i64.const 0)
        )"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("lib.wasm"), wasm).unwrap();
        let config = json!({
            "function_modules":{"lib":{"type":"wasm","abi":"pc-v1","file":"lib.wasm"}},
            "functions":{"my_fn":{"module":"lib","export":"f","execution":"inline"}}
        });
        let manager = ProcessChainExternals::new();
        register_functions(&manager, dir.path(), &config)
            .await
            .unwrap();
        for (path, value) in [
            ("/function_modules/lib/abi", json!("pc-v2")),
            ("/function_modules/lib/file", json!("absent")),
            ("/function_modules/lib/type", json!("unknown")),
            ("/functions/my_fn/module", json!("missing")),
            ("/functions/my_fn/export", json!("unlisted")),
            ("/functions/my_fn/execution", json!("invalid")),
            ("/functions", json!({"eq":{"module":"lib","export":"f"}})),
            (
                "/functions",
                json!({"forward":{"module":"lib","export":"f"}}),
            ),
        ] {
            let mut bad = config.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(
                register_functions(&ProcessChainExternals::new(), dir.path(), &bad)
                    .await
                    .is_err(),
                "{path}"
            );
        }
        let mut bad = config;
        bad["js_externals"] = json!({"my_fn":"also.js"});
        assert!(
            register_functions(&ProcessChainExternals::new(), dir.path(), &bad)
                .await
                .is_err()
        );
        assert_eq!(manager.get_external_commands().len(), 1);
    }
}

#[cfg(feature = "wasm")]
mod wasm {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::io::Read;
    use std::path::{Path, PathBuf};
    use std::sync::Weak;

    use anyhow::{Context, Result, anyhow, ensure};
    use cyfs_gateway_lib::{get_external_commands, normalize_config_file_path};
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
            };
            let native = get_external_commands(Weak::new());
            for (name, binding) in &config.bindings {
                ensure!(
                    config.modules.contains_key(&binding.module),
                    "functions.{name}: unknown module '{}'",
                    binding.module
                );
                ensure!(!binding.export.is_empty(), "functions.{name}: empty export");
                ensure!(
                    !native.iter().any(|(id, _)| id == name)
                        && raw
                            .get("js_externals")
                            .and_then(|js| js.get(name))
                            .is_none(),
                    "functions.{name}: command name already in use"
                );
            }
            Ok(config)
        }

        pub(super) fn load(self, dir: &Path) -> Result<Vec<(String, PureFunctionRef)>> {
            let runtime = WasmRuntime::new(self.concurrency).map_err(anyhow::Error::msg)?;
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
