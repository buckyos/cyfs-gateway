use super::exec::{
    JavaScriptExecutor, JavaScriptFunctionCaller, JsExecError, RuntimeHandleWrapper,
};
use super::stats::{CommandCounter, JsRuntimeStats, QueuedCall};
use crate::block::CommandArgs;
use crate::chain::Context;
use crate::cmd::CommandResult;
use crate::collection::CollectionValue;
use crate::{EnvManager, cmd::*};
use std::cell::RefCell;
use std::collections::HashMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;
use tokio::sync::oneshot;

struct JavaScriptExternalCommand {
    name: String,
    context: JavaScriptExecutor,
    help: Option<JavaScriptFunctionCaller>,
    check: Option<JavaScriptFunctionCaller>,
    exec: JavaScriptFunctionCaller,
}

impl JavaScriptExternalCommand {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn load(
        runtime_handle: RuntimeHandleWrapper,
        name: &str,
        src: &str,
    ) -> Result<Self, String> {
        let context: JavaScriptExecutor = JavaScriptExecutor::new(runtime_handle)?;
        context.load(src).map_err(|e| {
            let msg = format!("Failed to load JavaScript source: {}, {}", name, e);
            error!("{}", msg);
            msg
        })?;

        let mut js_context = context.context().lock().unwrap();
        let exec = JavaScriptFunctionCaller::load(name, &mut js_context)?;

        let help = JavaScriptFunctionCaller::load_option("help", &mut js_context)?;
        let check = JavaScriptFunctionCaller::load_option("check", &mut js_context)?;

        drop(js_context);
        Ok(Self {
            name: name.to_string(),
            context,
            help,
            check,
            exec,
        })
    }

    pub fn help(&self, name: &str, help_type: CommandHelpType) -> String {
        if let Some(help) = &self.help {
            let mut context = self.context.context().lock().unwrap();
            let args = vec![
                CollectionValue::String(name.to_string()),
                CollectionValue::String(help_type.as_str().to_string()),
            ];

            match help.call(&mut context, args) {
                Ok(Some(result)) => result,
                Ok(None) => format!("No help available for command: {}", name),
                Err(e) => {
                    let msg = format!("Failed to call help function: {}, {}", name, e);
                    error!("{}", msg);
                    msg
                }
            }
        } else {
            format!("No help function defined for command: {}", name)
        }
    }

    pub fn exec(
        &self,
        env_manager: EnvManager,
        args: Vec<CollectionValue>,
    ) -> Result<CommandResult, JsExecError> {
        let mut js_context = self.context.context().lock().unwrap();
        self.exec
            .exec_call(&mut js_context, env_manager, args)
            .map_err(|mut e| {
                e.message = format!("Failed to execute command: {}, {}", self.name, e.message);
                error!("{}", e.message);
                e
            })
            .map(|ret| {
                info!("Command {} executed successfully {:?}", self.name, ret);
                ret
            })
    }
}

enum AsyncRequest {
    Exit(()),
    Unload(String),
    Load(
        RuntimeHandleWrapper,
        String,
        String,
        oneshot::Sender<Result<(), String>>,
    ),
    Help(String, CommandHelpType, oneshot::Sender<String>),
    // FIXME: The Check command is not used in the current implementation, but it can be added later if needed.
    // Check(String, CommandArgs, oneshot::Sender<Result<(), String>>),
    Exec(
        String,
        EnvManager,
        Vec<CollectionValue>,
        oneshot::Sender<Result<CommandResult, String>>,
        Option<QueuedCall>,
    ),
}

impl AsyncRequest {
    pub fn is_exit(&self) -> bool {
        matches!(self, AsyncRequest::Exit(_))
    }

    pub fn _type(&self) -> &'static str {
        match self {
            AsyncRequest::Exit(_) => "Exit",
            AsyncRequest::Unload(_) => "Unload",
            AsyncRequest::Load(_, _, _, _) => "Load",
            AsyncRequest::Help(_, _, _) => "Help",
            // AsyncRequest::Check(_, _, _) => "Check",
            AsyncRequest::Exec(..) => "Exec",
        }
    }
}

type AsyncRequestSenderRef = Arc<Mutex<mpsc::Sender<AsyncRequest>>>;

thread_local! {
    static COMMANDS: RefCell<HashMap<String, JavaScriptExternalCommand>> = RefCell::new(HashMap::new());
}

pub struct AsyncJavaScriptCommandExecutor {
    sender: Arc<OnceCell<AsyncRequestSenderRef>>,
}

impl AsyncJavaScriptCommandExecutor {
    pub fn new() -> Self {
        Self {
            sender: Arc::new(OnceCell::new()),
        }
    }

    async fn get_sender(&self) -> &AsyncRequestSenderRef {
        self.sender
            .get_or_init(|| async {
                let (tx, rx) = mpsc::channel::<AsyncRequest>();
                Self::start(rx);
                Arc::new(Mutex::new(tx))
            })
            .await
    }

    pub async fn load_command(
        &self,
        name: String,
        src: String,
        stats: Option<&JsRuntimeStats>,
    ) -> Result<AsyncJavaScriptExternalCommand, String> {
        let sender = self.get_sender().await;
        let mut ret = AsyncJavaScriptExternalCommand::new(name, sender.clone());
        ret.load(src).await?;
        ret.attach_stats(stats);
        Ok(ret)
    }

    fn start(rx: mpsc::Receiver<AsyncRequest>) {
        let _worker = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _guard = rt.enter();
            loop {
                match rx.recv() {
                    Ok(request) => {
                        if request.is_exit() {
                            info!("AsyncJavaScriptCommandExecutor received exit request");
                            break;
                        }

                        let result = panic::catch_unwind(AssertUnwindSafe(|| {
                            Self::handle_request(request);
                        }));

                        if let Err(e) = result {
                            error!("AsyncJavaScriptCommandExecutor panicked: {:?}", e);
                        }
                    }
                    Err(_) => break,
                }
            }

            COMMANDS.with(|cmds| {
                info!(
                    "Stopping AsyncJavaScriptCommandExecutor, clearing commands: {}",
                    cmds.borrow().len()
                );
                cmds.borrow_mut().clear();
            });
            info!("AsyncJavaScriptCommandExecutor stopped");
        });
    }

    pub(crate) fn unload(&self, name: &str) {
        if let Some(sender) = self.sender.get() {
            let _ = sender
                .lock()
                .unwrap()
                .send(AsyncRequest::Unload(name.to_owned()));
        }
    }

    pub fn stop(&self) {
        if let Some(sender) = self.sender.get()
            && let Err(e) = sender.lock().unwrap().send(AsyncRequest::Exit(()))
        {
            error!("Failed to send exit request: {}", e);
        }
    }

    fn handle_request(request: AsyncRequest) {
        match request {
            AsyncRequest::Unload(name) => {
                COMMANDS.with(|cmds| cmds.borrow_mut().remove(&name));
            }
            AsyncRequest::Load(runtime_handle, name, src, responder) => {
                Self::on_load(runtime_handle, name, src, responder)
            }
            AsyncRequest::Help(name, help_type, responder) => {
                Self::on_help(name, help_type, responder)
            }
            AsyncRequest::Exec(name, env_manager, args, responder, timing) => {
                Self::on_exec(name, env_manager, args, responder, timing)
            }
            _ => unreachable!("Unexpected request type: {:?}", request._type()),
        }
    }

    fn on_load(
        runtime_handle: RuntimeHandleWrapper,
        name: String,
        src: String,
        responder: oneshot::Sender<Result<(), String>>,
    ) {
        let contains = COMMANDS.with(|cmds| cmds.borrow().contains_key(&name));
        if contains {
            let msg = format!("Command {} already loaded", name);
            error!("{}", msg);
            if responder.send(Err(msg)).is_err() {
                error!("Failed to send load error for {}", name);
            }
            return;
        }

        match JavaScriptExternalCommand::load(runtime_handle, &name, &src) {
            Ok(cmd) => {
                COMMANDS.with(|cmds| {
                    cmds.borrow_mut().insert(name.clone(), cmd);
                });

                if responder.send(Ok(())).is_err() {
                    error!("Failed to send load result for {}", name);
                } else {
                    info!("Successfully loaded js command: {}", name);
                }
            }
            Err(e) => {
                if responder.send(Err(e)).is_err() {
                    error!("Failed to send load error for {}", name);
                }
            }
        }
    }

    fn on_help(name: String, help_type: CommandHelpType, responder: oneshot::Sender<String>) {
        COMMANDS.with(|cmds| {
            if let Some(cmd) = cmds.borrow().get(&name) {
                let help = cmd.help(&name, help_type);
                if responder.send(help).is_err() {
                    error!("Failed to send help for {}", name);
                }
            } else {
                let msg = format!("Command {} not found", name);
                error!("{}", msg);
                let _ = responder.send(msg);
            }
        });
    }

    fn on_exec(
        name: String,
        env_manager: EnvManager,
        args: Vec<CollectionValue>,
        responder: oneshot::Sender<Result<CommandResult, String>>,
        timing: Option<QueuedCall>,
    ) {
        COMMANDS.with(|cmds| {
            if let Some(cmd) = cmds.borrow().get(&name) {
                let result = match timing {
                    Some(call) => call.measure(|| cmd.exec(env_manager, args)),
                    None => cmd.exec(env_manager, args),
                };
                match result {
                    Ok(result) => {
                        if responder.send(Ok(result)).is_err() {
                            error!("Failed to send exec result for {}", name);
                        }
                    }
                    Err(e) => {
                        if responder.send(Err(e.message)).is_err() {
                            error!("Failed to send exec error for {}", name);
                        }
                    }
                }
            } else {
                let msg = format!("Command {} not found", name);
                error!("{}", msg);
                let _ = responder.send(Err(msg));
            }
        });
    }
}

pub type AsyncJavaScriptCommandExecutorRef = Arc<AsyncJavaScriptCommandExecutor>;

pub struct AsyncJavaScriptExternalCommand {
    name: String,
    sender: AsyncRequestSenderRef,
    counter: Option<CommandCounter>,
}

impl AsyncJavaScriptExternalCommand {
    fn new(name: String, sender: AsyncRequestSenderRef) -> Self {
        Self {
            name,
            sender,
            counter: None,
        }
    }

    pub(crate) fn attach_stats(&mut self, stats: Option<&JsRuntimeStats>) {
        self.counter = stats.map(|stats| stats.register(self.name()));
    }

    pub async fn load(&self, src: String) -> Result<(), String> {
        let runtime_handle = RuntimeHandleWrapper::default();

        let (tx, rx) = oneshot::channel();
        let request = AsyncRequest::Load(runtime_handle, self.name.clone(), src, tx);
        let ret = self.sender.lock().unwrap().send(request);
        if ret.is_ok() {
            match rx.await {
                Ok(result) => result,
                Err(e) => {
                    let msg = format!("Failed to receive load response: {}", e);
                    error!("{}", msg);
                    Err(msg)
                }
            }
        } else {
            Err(format!("Failed to send load request for {}", self.name))
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

#[async_trait::async_trait]
impl ExternalCommand for AsyncJavaScriptExternalCommand {
    fn help(&self, name: &str, help_type: CommandHelpType) -> String {
        let rt = tokio::runtime::Handle::current();
        let (tx, rx) = oneshot::channel();
        let request = AsyncRequest::Help(name.to_string(), help_type, tx);
        if self.sender.lock().unwrap().send(request).is_ok() {
            match rt.block_on(rx) {
                Ok(help) => help,
                Err(e) => {
                    error!("Failed to receive help response: {}", e);
                    format!("Failed to get help for command {}: {}", name, e)
                }
            }
        } else {
            format!("Failed to send help request for command {}", name)
        }
    }

    fn check(&self, _args: &CommandArgs) -> Result<(), String> {
        Ok(()) // No check implemented for async js commands
    }

    async fn exec(
        &self,
        context: &Context,
        args: &[CollectionValue],
        _origin_args: &CommandArgs,
    ) -> Result<CommandResult, String> {
        let (tx, rx) = oneshot::channel();
        let name = self.name.clone();
        let env = context.env().clone();
        let args = args.to_vec();
        let ret = {
            let sender = self.sender.lock().unwrap();
            // Do not charge argument preparation or producer lock contention
            // to the FIFO. Uninstrumented commands never read the clock.
            let timing = self.counter.as_ref().map(QueuedCall::new);
            sender.send(AsyncRequest::Exec(name, env, args, tx, timing))
        };
        if ret.is_ok() {
            // Wait for the response
            match rx.await {
                Ok(result) => result,
                Err(e) => {
                    let msg = format!("Failed to receive exec response: {}", e);
                    error!("{}", msg);
                    Err(msg)
                }
            }
        } else {
            Err(format!(
                "Failed to send exec request for command {}",
                self.name
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Env, EnvLevel};

    #[tokio::test]
    async fn js_stats_count_executions_when_the_reply_is_abandoned() {
        let stats = JsRuntimeStats::default();
        let worker = AsyncJavaScriptCommandExecutor::new();
        let cmd = worker
            .load_command(
                "probe".into(),
                "function probe(ctx) { return true; }".into(),
                Some(&stats),
            )
            .await
            .unwrap();
        let global = Arc::new(Env::new(EnvLevel::Global, None));
        let env = EnvManager::new(global.clone(), global.create_child_env(EnvLevel::Chain));
        let enqueue = |reply| {
            let request = AsyncRequest::Exec(
                cmd.name.clone(),
                env.clone(),
                vec![CollectionValue::String(cmd.name.clone())],
                reply,
                cmd.counter.as_ref().map(QueuedCall::new),
            );
            assert!(cmd.sender.lock().unwrap().send(request).is_ok());
        };

        // Drop the receiver first to make cancellation deterministic. A second
        // request on the same FIFO proves the worker completed both calls.
        let (tx, rx) = oneshot::channel();
        drop(rx);
        enqueue(tx);
        let (tx, rx) = oneshot::channel();
        enqueue(tx);
        rx.await.unwrap().unwrap();
        let snapshot = stats.snapshot();
        let counts = &snapshot.commands["probe"];
        assert_eq!((counts.calls, counts.errors, counts.exceptions), (2, 0, 0));
        worker.stop();
    }
}
