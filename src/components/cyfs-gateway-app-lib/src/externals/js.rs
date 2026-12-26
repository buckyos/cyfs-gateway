use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use cyfs_gateway_lib::{ProcessChainExternals, normalize_config_file_path};
use serde_json::Value;

pub(super) async fn register_js_externals(
    registry: &ProcessChainExternals,
    base_dir: &Path,
    config: Option<&Value>,
) -> Result<()> {
    let Some(scripts) = config.and_then(Value::as_object) else {
        return Ok(());
    };
    for (name, source_path) in scripts {
        let source_path = source_path
            .as_str()
            .ok_or_else(|| anyhow!("js_externals.{} must be a string file path", name))?;
        let path = normalize_config_file_path(PathBuf::from(source_path), base_dir);
        let source = tokio::fs::read_to_string(&path).await.map_err(|e| {
            anyhow!(
                "read js external {} from {} failed: {}",
                name,
                path.display(),
                e
            )
        })?;
        registry
            .add_js_external(name, source)
            .await
            .map_err(|e| anyhow!("register js external {} failed: {}", name, e))?;
    }
    Ok(())
}
