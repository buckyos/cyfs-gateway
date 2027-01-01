use super::coll_wrapper::CollectionWrapperHelper;
use super::context_wrapper::ContextWrapper;
use super::env_wrapper::EnvManagerWrapper;
use super::pac::PACEnvFunctionsWrapper;
use crate::CommandResult;
use crate::chain::EnvManager;
use crate::collection::CollectionValue;
use boa_engine::prelude::*;
use boa_engine::{
    Context as JsContext, JsObject, JsValue, Source, Trace, js_string, property::Attribute,
};
use boa_gc::Tracer;
use boa_runtime::Console;
use std::error::Error;
use std::ops::Deref;
use std::sync::Mutex;

// Preserve the distinction between a thrown JS exception and a bridge
// error (for example an invalid result shape) without parsing error text.
pub(super) struct JsExecError {
    pub message: String,
    pub exception: bool,
}

impl From<String> for JsExecError {
    fn from(message: String) -> Self {
        Self {
            message,
            exception: false,
        }
    }
}

pub struct JavaScriptExecutor {
    context: Mutex<JsContext>,
}

#[derive(Clone, JsData, Finalize)]
pub struct RuntimeHandleWrapper(tokio::runtime::Handle);

impl RuntimeHandleWrapper {
    pub fn new(handle: tokio::runtime::Handle) -> Self {
        Self(handle)
    }
}

impl Default for RuntimeHandleWrapper {
    fn default() -> Self {
        Self(tokio::runtime::Handle::current())
    }
}

impl Deref for RuntimeHandleWrapper {
    type Target = tokio::runtime::Handle;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

unsafe impl Trace for RuntimeHandleWrapper {
    unsafe fn trace(&self, _tracer: &mut Tracer) {
        // No need to trace any JavaScript objects, as collection is Arc<dyn SetCollection>
        // Arc itself manages memory, garbage collector does not need to intervene
    }

    unsafe fn trace_non_roots(&self) {
        // No need to trace non-root objects, as there are no references to JavaScript objects
    }

    fn run_finalizer(&self) {
        // No special finalization needed, Arc will handle memory management
    }
}

impl JavaScriptExecutor {
    pub fn new(runtime_handle: RuntimeHandleWrapper) -> Result<Self, String> {
        let mut context = JsContext::default();

        context.insert_data(runtime_handle);

        // Register console object
        let console = Console::init(&mut context);

        // Register the console as a global property to the context.
        context
            .register_global_property(js_string!(Console::NAME), console, Attribute::all())
            .map_err(|e| {
                let msg = format!("Failed to register console: {}", e);
                error!("{}", msg);
                msg
            })?;

        // Register PAC environment functions
        PACEnvFunctionsWrapper::register_env(&mut context).map_err(|e| {
            let msg = format!("Failed to register PAC environment functions: {}", e);
            error!("{}", msg);
            msg
        })?;

        // Register collection wrappers
        CollectionWrapperHelper::register_all(&mut context)?;

        // Register ContextWrapper
        ContextWrapper::register(&mut context)?;
        EnvManagerWrapper::register(&mut context)?;

        let context = Mutex::new(context);

        Ok(Self { context })
    }

    pub fn context(&self) -> &Mutex<JsContext> {
        &self.context
    }

    // Evaluate the PAC script
    pub fn load(&self, src: &str) -> Result<(), String> {
        let mut context = self.context.lock().unwrap();

        let src = Source::from_bytes(src.as_bytes());
        context.eval(src).map_err(|e| {
            let mut source = e.source();
            while let Some(err) = source {
                println!("Caused by: {:?}", err);
                source = err.source();
            }

            let msg = format!("failed to eval js script: {:?}, {:?}", e, e.source());
            error!("{}", msg);
            msg
        })?;

        Ok(())
    }
}

pub struct JavaScriptFunctionCaller {
    name: String,
    caller: JsObject,
}

impl JavaScriptFunctionCaller {
    pub fn load(name: &str, context: &mut JsContext) -> Result<Self, String> {
        let func = context
            .global_object()
            .get(js_string!(name), context)
            .map_err(|e| {
                let msg = format!("failed to get function: {}, {:?}", name, e);
                error!("{}", msg);
                msg
            })?;

        // Check if the {name} is a not none and a function
        if func.is_null_or_undefined() {
            let msg = format!("{} is not defined yet!", name);
            error!("{}", msg);
            return Err(msg);
        }

        let func = func.as_callable().ok_or_else(|| {
            let msg = format!("{} is not a callable function!", name);
            error!("{}", msg);
            msg
        })?;

        Ok(Self {
            name: name.to_string(),
            caller: func.clone(),
        })
    }

    pub fn load_option(name: &str, context: &mut JsContext) -> Result<Option<Self>, String> {
        if context
            .global_object()
            .has_own_property(js_string!(name), context)
            .map_err(|e| {
                let msg = format!("Failed to check if function {} exists: {}", name, e);
                error!("{}", msg);
                msg
            })?
        {
            Self::load(name, context).map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn call(
        &self,
        context: &mut JsContext,
        args: Vec<CollectionValue>,
    ) -> Result<Option<String>, String> {
        // Convert args to JsValue
        let mut js_args: Vec<_> = Vec::with_capacity(args.len());

        for arg in args.into_iter() {
            let js_value = CollectionWrapperHelper::collection_value_to_js_value(arg, context)
                .map_err(|e| {
                    let msg = format!("Failed to convert argument to JsValue: {:?}", e);
                    error!("{}", msg);
                    msg
                })?;

            js_args.push(js_value);
        }

        info!("Calling function {} with args: {:?}", self.name, js_args);

        // Call the function
        let result = self
            .caller
            .call(&JsValue::undefined(), &js_args, context)
            .map_err(|e| {
                let msg = format!("Failed to call function {}: {:?}", self.name, e);
                error!("{}", msg);
                msg
            })?;

        if result.is_null_or_undefined() {
            let msg = format!("Function {} returned null or undefined", self.name);
            info!("{}", msg);
            return Ok(None);
        }

        // Check if the result is a string
        let result_str = result.as_string().ok_or_else(|| {
            let msg = format!("Function {} did not return a string", self.name);
            error!("{}", msg);
            msg
        })?;

        Ok(Some(result_str.to_std_string_escaped()))
    }

    pub(super) fn exec_call(
        &self,
        context: &mut JsContext,
        env_manager: EnvManager,
        args: Vec<CollectionValue>,
    ) -> Result<CommandResult, JsExecError> {
        assert!(
            !args.is_empty(),
            "JavaScript function must have at least one argument"
        );

        // Convert args to JsValue
        let mut js_args: Vec<_> = Vec::with_capacity(args.len());

        // Covers argument conversion, user code and getters on structured
        // results. The worker may handle a different fork on its next call.
        let _call = super::scope::CallGuard::enter(env_manager.get_global());

        let context_wrapper = ContextWrapper::new(&env_manager);
        let js_context: JsObject = context_wrapper.into_js_object(context).map_err(|e| {
            let msg = format!("Failed to convert ContextWrapper to JsObject: {:?}", e);
            error!("{}", msg);
            msg
        })?;
        js_args.push(js_context.into());

        // The first argument is the command name, which is not used here
        for arg in args.into_iter().skip(1) {
            let js_value = CollectionWrapperHelper::collection_value_to_js_value(arg, context)
                .map_err(|e| {
                    let msg = format!("Failed to convert argument to JsValue: {:?}", e);
                    error!("{}", msg);
                    msg
                })?;

            js_args.push(js_value);
        }

        info!("Calling function {} with args: {:?}", self.name, js_args);

        // Call the function
        let result = self
            .caller
            .call(&JsValue::undefined(), &js_args, context)
            .map_err(|e| {
                let msg = format!("Failed to call function {}: {:?}", self.name, e);
                error!("{}", msg);
                JsExecError {
                    message: msg,
                    exception: true,
                }
            })?;

        /*
        return; // as success
        return true; // as success
        return false; // as error
        return {
            state: bool,
            result: CollectionValue,
        };
         */
        if result.is_null_or_undefined() {
            let msg = format!("Function {} returned null or undefined", self.name);
            info!("{}", msg);
            return Ok(CommandResult::success());
        }

        // Check if the result is boolean
        if let Some(boolean) = result.as_boolean() {
            if boolean {
                return Ok(CommandResult::success_with_value(CollectionValue::Bool(
                    true,
                )));
            } else {
                return Ok(CommandResult::error_with_value(CollectionValue::Bool(
                    false,
                )));
            }
        }

        // Then check if the result is an object
        let return_object = result.as_object().ok_or_else(|| {
            let msg = format!("Function {} did not return an object", self.name);
            error!("{}", msg);
            msg
        })?;

        // Get the state and result from the return object
        let state = return_object
            .get(js_string!("state"), context)
            .map_err(|e| {
                let msg = format!("Failed to get 'state' from return object: {:?}", e);
                error!("{}", msg);
                JsExecError {
                    message: msg,
                    exception: true,
                }
            })?
            .as_boolean()
            .ok_or_else(|| {
                let msg = "'state' is not a boolean in return object".to_string();
                error!("{}", msg);
                msg
            })?;

        let value: JsValue = return_object
            .get(js_string!("result"), context)
            .map_err(|e| {
                let msg = format!("Failed to get 'result' from return object: {:?}", e);
                error!("{}", msg);
                JsExecError {
                    message: msg,
                    exception: true,
                }
            })?;
        let value = CollectionWrapperHelper::js_value_to_collection_value(&value, context)
            .map_err(|e| {
                let msg = format!("Failed to convert result to CollectionValue: {:?}", e);
                error!("{}", msg);
                msg
            })?;

        let ret = match state {
            true => CommandResult::success_with_value(value),
            false => CommandResult::error_with_value(value),
        };

        Ok(ret)
    }
}
