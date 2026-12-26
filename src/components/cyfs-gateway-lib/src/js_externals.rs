use std::sync::Arc;

use cyfs_process_chain::{ExternalCommandFactory, ExternalCommandRef};

use crate::{ConfigErrorCode, ConfigResult, config_err};

/// Hook-local registry shared by pure functions and JS commands.
#[derive(Clone)]
pub struct ProcessChainExternals {
    command_factory: ExternalCommandFactory,
}

// Preserve existing gateway and embedding APIs.
pub type JsExternalsManager = ProcessChainExternals;
pub type JsExternalsManagerRef = Arc<JsExternalsManager>;

impl ProcessChainExternals {
    /// Reuse the hook-local command registry without initializing a JS worker.
    pub fn add_pure_function(
        &self,
        name: &str,
        function: cyfs_process_chain::PureFunctionRef,
    ) -> ConfigResult<()> {
        self.command_factory
            .register_pure_function(name, function)
            .map_err(|e| {
                config_err!(
                    ConfigErrorCode::InvalidConfig,
                    "register function '{}' failed: {}",
                    name,
                    e
                )
            })
    }

    pub fn new() -> Self {
        Self {
            command_factory: ExternalCommandFactory::new(),
        }
    }

    pub async fn add_js_external(&self, name: &str, source: String) -> ConfigResult<()> {
        self.command_factory
            .register_js_external_command(name, source)
            .await
            .map_err(|e| {
                config_err!(
                    ConfigErrorCode::InvalidConfig,
                    "register js external command '{}' failed: {}",
                    name,
                    e
                )
            })
    }

    pub fn get_external_commands(&self) -> Vec<(String, ExternalCommandRef)> {
        let mut command_names = self.command_factory.get_command_list();
        command_names.sort();

        let mut commands = Vec::new();
        for name in command_names {
            if let Some(command) = self.command_factory.get_command(name.as_str()) {
                commands.push((name, command));
            }
        }

        commands
    }
}
