use super::types::*;
use crate::block::{CommandArg, CommandArgs};
use crate::chain::{Context, ParserContext};
use crate::collection::CollectionValue;
use crate::js::{AsyncJavaScriptCommandExecutor, AsyncJavaScriptCommandExecutorRef};
use clap::{Arg, Command};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[async_trait::async_trait]
pub trait ExternalCommand: Send + Sync {
    /// Opt in to a host-specific form of an otherwise built-in command.
    fn overrides_builtin(&self, _args: &CommandArgs) -> bool {
        false
    }

    fn help(&self, name: &str, _help_type: CommandHelpType) -> String {
        format!("Usage: {}", name)
    }

    fn check(&self, args: &CommandArgs) -> Result<(), String>;

    /// Validate one call site at link time. Commands may return a specialized
    /// instance for these exact source arguments, shared by all request forks.
    /// Overrides must perform the same validation as `check` and keep any
    /// command-wide mutable state shared. Arguments are still evaluated per call.
    fn prepare(&self, args: &CommandArgs) -> Result<Option<ExternalCommandRef>, String> {
        self.check(args)?;
        Ok(None)
    }

    /// Optional fast path for calls with fixed scalar arguments. The block
    /// interpreter calls this at execution time, after prepare. Some (including
    /// an error) completes the call. None must leave all state untouched so
    /// exec can run exactly once. Direct callers of exec retain the async API.
    fn try_exec_ready(
        &self,
        _context: &Context,
        _args: &[CollectionValue],
        _origin_args: &CommandArgs,
    ) -> Option<Result<CommandResult, String>> {
        None
    }

    async fn exec(
        &self,
        context: &Context,
        args: &[CollectionValue],
        origin_args: &CommandArgs,
    ) -> Result<CommandResult, String>;
}

pub type ExternalCommandRef = Arc<Box<dyn ExternalCommand>>;

#[derive(Clone)]
pub struct ExternalCommandFactory {
    // None reserves a name while the JS worker compiles it. Readers only
    // see fully initialized commands. No registry lock spans an await.
    commands: Arc<Mutex<HashMap<String, Option<ExternalCommandRef>>>>,
    js_command_executor: AsyncJavaScriptCommandExecutorRef,
}

struct PendingJsRegistration<'a> {
    factory: &'a ExternalCommandFactory,
    name: &'a str,
}

impl Drop for PendingJsRegistration<'_> {
    fn drop(&mut self) {
        let mut commands = self.factory.commands.lock().unwrap();
        if matches!(commands.get(self.name), Some(None)) {
            // A cancelled future may have left an unacknowledged Load in
            // flight. Queue cleanup before allowing anyone to reuse the
            // name. FIFO ordering also covers cancellation after the ack.
            self.factory.js_command_executor.unload(self.name);
            commands.remove(self.name);
        }
    }
}

impl ExternalCommandFactory {
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&self, name: &str, command: Option<ExternalCommandRef>) -> Result<(), String> {
        let mut commands = self.commands.lock().unwrap();
        if commands.contains_key(name) {
            let msg = format!("External command {} already exists", name);
            error!("{}", msg);
            return Err(msg);
        }

        commands.insert(name.to_string(), command);
        Ok(())
    }

    pub fn register(&self, name: &str, command: ExternalCommandRef) -> Result<(), String> {
        self.insert(name, Some(command))?;
        info!("Registered external command: {}", name);
        Ok(())
    }

    pub async fn register_js_external_command(
        &self,
        name: &str,
        source: String,
    ) -> Result<(), String> {
        self.register_js_external_command_with_stats(name, source, None)
            .await
    }

    /// Attach a shared collector to this command only, at registration time.
    pub async fn register_js_external_command_with_stats(
        &self,
        name: &str,
        source: String,
        stats: Option<&crate::JsRuntimeStats>,
    ) -> Result<(), String> {
        self.insert(name, None)?;
        let _reservation = PendingJsRegistration {
            factory: self,
            name,
        };
        let mut cmd = self
            .js_command_executor
            .load_command(name.to_owned(), source, None)
            .await
            .map_err(|e| {
                let msg = format!(
                    "Failed to register JavaScript external command '{}': {}",
                    name, e
                );
                error!("{}", msg);
                msg
            })?;

        let mut commands = self.commands.lock().unwrap();
        let Some(slot @ None) = commands.get_mut(name) else {
            return Err(format!("Registration of {name} was cancelled"));
        };
        cmd.attach_stats(stats);
        *slot = Some(Arc::new(Box::new(cmd)));
        Ok(())
    }

    pub fn get_command(&self, name: &str) -> Option<ExternalCommandRef> {
        let commands = self.commands.lock().unwrap();
        commands.get(name).cloned().flatten()
    }

    pub fn get_command_list(&self) -> Vec<String> {
        let commands = self.commands.lock().unwrap();
        commands
            .iter()
            .filter_map(|(name, cmd)| cmd.as_ref().map(|_| name.clone()))
            .collect()
    }

    pub fn finalize(&self) {
        self.js_command_executor.stop();

        // Clear all commands
        let mut commands = self.commands.lock().unwrap();
        info!(
            "Unregistering all external commands, count: {}",
            commands.len()
        );
        commands.clear();
    }
}

lazy_static::lazy_static! {
    // Global command parser factory instance
    pub static ref EXTERNAL_COMMAND_FACTORY: ExternalCommandFactory = ExternalCommandFactory::new();
}

// call <command> <args...>
pub struct ExternalCommandParser {
    cmd: Command,
}

impl ExternalCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("call")
            .about("Call an external or user-defined command with arguments")
            .after_help(
                r#"
Note:
  - All external commands must be registered with the runtime beforehand.
  - If the command is not found, an error will be returned.
  - This command is useful to invoke plugin-based or user-defined logic
    without polluting the internal command namespace.

Examples:
  call verify_token $REQ.token
  call user_lookup alice
  call plugin.process_json '{"key": "value"}'
  call local::user_lookup alice
  call global::verify_token $REQ.token
"#,
            )
            .arg(
                Arg::new("command")
                    .help("The external command to execute")
                    .required(true),
            )
            .arg(
                Arg::new("args")
                    .help("Arguments for the external command")
                    .num_args(0..)
                    .trailing_var_arg(true),
            );

        Self { cmd }
    }
}

impl Default for ExternalCommandFactory {
    fn default() -> Self {
        Self {
            commands: Arc::new(Mutex::new(HashMap::new())),
            js_command_executor: Arc::new(AsyncJavaScriptCommandExecutor::new()),
        }
    }
}

impl Default for ExternalCommandParser {
    fn default() -> Self {
        Self::new()
    }
}

impl CommandParser for ExternalCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::External
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid external command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let cmd_index = matches.index_of("command").ok_or_else(|| {
            let msg = "Command argument 'command' is required".to_string();
            error!("{}", msg);
            msg
        })?;

        let cmd = &args[cmd_index];

        // Ensure the command argument is a literal string
        if !cmd.is_literal() {
            let msg = format!("Command must be a string, got: {:?}", cmd);
            error!("{}", msg);
            return Err(msg);
        }

        let cmd = cmd.as_literal_str().unwrap();
        let command = context.get_external_command(cmd).ok_or_else(|| {
            let msg = format!("External command '{}' not found", cmd);
            error!("{}", msg);
            msg
        })?;

        let args = match matches.index_of("command") {
            Some(index) => {
                let args = args.as_slice().get(index..).unwrap();
                CommandArgs::new(args.to_owned())
            }
            None => CommandArgs::new_empty(),
        };

        let command = command.prepare(&args)?.unwrap_or(command);
        let executor = ExternalCommandExecutor::new(cmd.to_owned(), command, args);
        Ok(Arc::new(Box::new(executor)))
    }
}

// EXEC command executer
pub struct ExternalCommandExecutor {
    name: String,
    command: ExternalCommandRef,
    args: CommandArgs,
    fixed_values: Option<Box<[CollectionValue]>>,
}

impl ExternalCommandExecutor {
    pub fn new(name: String, command: ExternalCommandRef, args: CommandArgs) -> Self {
        let fixed_values = if args.is_literal() {
            args.iter().map(CommandArg::literal_value).collect()
        } else {
            None
        };
        Self {
            name,
            command,
            args,
            fixed_values,
        }
    }

    fn finish(&self, result: Result<CommandResult, String>) -> Result<CommandResult, String> {
        let ret = result.map_err(|e| {
            let msg = format!("Failed to execute external command: {}", e);
            error!("{}", msg);
            msg
        })?;
        debug!(
            "Executed external command: {}, args: {:?}, result: {:?}",
            self.name, self.args, ret
        );
        Ok(ret)
    }
}

#[async_trait::async_trait]
impl CommandExecutor for ExternalCommandExecutor {
    fn dispatch<'a>(&'a self, context: &'a Context) -> CommandExecution<'a> {
        if let Some(args) = self.fixed_values.as_deref()
            && let Some(result) = self.command.try_exec_ready(context, args, &self.args)
        {
            return CommandExecution::Ready(self.finish(result));
        }
        CommandExecution::Async(self.exec(context))
    }

    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let evaluated;
        let args = if let Some(fixed) = &self.fixed_values {
            fixed.as_ref()
        } else {
            evaluated = CommandArg::evaluate_list(&self.args, context)
                .await
                .map_err(|e| {
                    let msg = format!("Failed to evaluate command arguments: {}", e);
                    error!("{}", msg);
                    msg
                })?;
            &evaluated
        };

        self.finish(self.command.exec(context, args, &self.args).await)
    }
}

#[cfg(test)]
mod registration_tests {
    use super::*;

    #[tokio::test]
    async fn abandoned_load_is_unpublished_and_the_name_is_reusable() -> Result<(), String> {
        let factory = ExternalCommandFactory::new();
        let name = "probe";
        let source = "function probe(ctx) { return true; }";
        // Simulate cancellation after the worker has loaded the command,
        // but before the registering future processes its acknowledgement.
        factory.insert(name, None)?;
        let pending = PendingJsRegistration {
            factory: &factory,
            name,
        };
        let loaded = factory
            .js_command_executor
            .load_command(name.into(), source.into(), None)
            .await?;
        assert!(factory.get_command(name).is_none());
        assert!(factory.get_command_list().is_empty());
        drop(loaded);
        drop(pending);
        let stats = crate::JsRuntimeStats::default();
        factory
            .register_js_external_command_with_stats(name, source.into(), Some(&stats))
            .await?;
        assert_eq!(factory.get_command_list(), [name]);
        assert_eq!(stats.snapshot().commands[name].calls, 0);
        Ok(())
    }
}
