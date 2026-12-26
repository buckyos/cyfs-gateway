//! Core Wasm implementation of process-chain pure functions (pc-v1).
//! Compiled code is shared. Each invocation has a fresh store and no imports.
mod codec;
#[cfg(test)]
mod group_tests;
mod resource;
mod worker;

pub use resource::WasmResourceGroup;

/// Measure the actual private paths without adding clocks to production calls.
#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod benchmark {
    pub use super::codec::{decode, encode};

    pub fn instantiate(module: &super::WasmModule) -> Result<(), String> {
        drop(std::hint::black_box(module.loaded.instantiate()?));
        Ok(())
    }

    pub async fn offload(runtime: &super::WasmRuntime) -> Result<super::FunctionResult, String> {
        runtime
            .run_worker(
                runtime.acquire()?,
                std::time::Duration::from_secs(1),
                || Ok(super::FunctionResult::Success(super::FunctionValue::Null)),
            )
            .await
    }
}

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use cyfs_process_chain::{
    FunctionResult, FunctionValue, MAX_FUNCTION_BYTES, PureFunction, PureFunctionRef,
};
use serde::Deserialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wasmi::{
    CompilationMode, Config, Engine, ExternType, Instance, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder, ValType,
};
use wasmparser::{Parser, Payload};

pub const ABI: &str = "pc-v1";
pub const MAX_MODULE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_INITIAL_MEMORY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone, Copy, Default, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmExecution {
    /// Run off the async executor with bounded admission.
    #[default]
    Worker,
    /// Explicit opt-in for trusted, short functions. Fuel and store limits still apply.
    Inline,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmLimits {
    pub memory_bytes: usize,
    pub fuel: u64,
    pub input_bytes: usize,
    pub output_bytes: usize,
    pub worker_timeout_ms: u64,
}

impl Default for WasmLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 4 * 1024 * 1024,
            fuel: 1_000_000,
            input_bytes: MAX_FUNCTION_BYTES,
            output_bytes: MAX_FUNCTION_BYTES,
            worker_timeout_ms: 1000,
        }
    }
}

impl WasmLimits {
    fn validate(self) -> Result<(), String> {
        if !(65536..=64 * 1024 * 1024).contains(&self.memory_bytes)
            || !(1..=100_000_000).contains(&self.fuel)
            || !(1..=MAX_FUNCTION_BYTES).contains(&self.input_bytes)
            || !(1..=MAX_FUNCTION_BYTES).contains(&self.output_bytes)
            || !(1..=60_000).contains(&self.worker_timeout_ms)
        {
            return Err("invalid Wasm memory, fuel, timeout or payload limits".into());
        }
        Ok(())
    }
}

/// Share one runtime across libraries to bound all queued and running calls together.
#[derive(Clone)]
pub struct WasmRuntime {
    engine: Engine,
    permits: Arc<Semaphore>,
    workers: Option<Arc<worker::WorkerPool>>,
    group: Option<Arc<resource::Group>>,
}

// Both permits travel with the job until the actual computation ends.
struct Admission {
    _global: OwnedSemaphorePermit,
    group: Option<(usize, OwnedSemaphorePermit)>,
}

impl WasmRuntime {
    pub fn new(max_concurrent: usize) -> Result<Self, String> {
        if !(1..=256).contains(&max_concurrent) {
            return Err("Wasm concurrency must be between 1 and 256".into());
        }
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .wasm_multi_memory(false)
            .set_max_recursion_depth(128);
        Ok(Self {
            engine: Engine::new(&config),
            permits: Arc::new(Semaphore::new(max_concurrent)),
            workers: None,
            group: None,
        })
    }

    /// Run Worker exports on a fixed set of private threads. Queued, running
    /// and Inline calls still share a single non-waiting admission limit.
    pub fn with_dedicated_workers(max_concurrent: usize, threads: usize) -> Result<Self, String> {
        Self::with_resource_groups(max_concurrent, threads, BTreeMap::new())
    }

    /// Create one dedicated pool shared by all groups. Unqualified loads use
    /// "default". An empty map preserves the ordinary dedicated FIFO path.
    pub fn with_resource_groups(
        max_concurrent: usize,
        threads: usize,
        groups: BTreeMap<String, WasmResourceGroup>,
    ) -> Result<Self, String> {
        let mut runtime = Self::new(max_concurrent)?;
        if !(1..=max_concurrent).contains(&threads) {
            return Err(format!(
                "Wasm worker threads must be between 1 and {max_concurrent}"
            ));
        }
        let pool = worker::WorkerPool::new(threads, max_concurrent, groups)?;
        runtime.group = pool.group(resource::DEFAULT_GROUP);
        runtime.workers = Some(Arc::new(pool));
        Ok(runtime)
    }

    /// Bind subsequent loads to a group without creating new limits or threads.
    /// Already loaded modules and all their exports keep their original group.
    pub fn for_group(&self, name: &str) -> Result<Self, String> {
        let group = self
            .workers
            .as_ref()
            .and_then(|pool| pool.group(name))
            .ok_or_else(|| format!("unknown Wasm resource group '{name}'"))?;
        Ok(Self {
            group: Some(group),
            ..self.clone()
        })
    }

    fn acquire(&self) -> Result<Admission, String> {
        // A group already at its limit must not consume another group's slot.
        let group = match &self.group {
            Some(group) => Some((group.index, group.acquire()?)),
            None => None,
        };
        let global = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| "Wasm concurrency limit reached")?;
        Ok(Admission {
            _global: global,
            group,
        })
    }

    async fn run_worker(
        &self,
        permit: Admission,
        timeout: Duration,
        run: impl FnOnce() -> Result<FunctionResult, String> + Send + 'static,
    ) -> Result<FunctionResult, String> {
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| "Wasm worker execution requires Tokio")?;
        if let Some(workers) = &self.workers {
            return workers.invoke(permit, timeout, run).await;
        }
        // Keep the permit until computation actually stops, including on caller cancellation.
        let mut task = runtime.spawn_blocking(move || {
            let _permit = permit;
            run()
        });
        match tokio::time::timeout(timeout, &mut task).await {
            Ok(result) => result.map_err(|e| format!("Wasm worker failed: {e}"))?,
            Err(_) => {
                // Cancels queued work. Running code is still subject to fuel.
                task.abort();
                Err("Wasm worker timed out".into())
            }
        }
    }

    pub fn load(&self, bytes: &[u8], limits: WasmLimits) -> Result<WasmModule, String> {
        limits.validate()?;
        if bytes.len() > MAX_MODULE_BYTES {
            return Err("Wasm module too large".into());
        }
        // Reject automatic execution before instantiation, even during config validation.
        for payload in Parser::new(0).parse_all(bytes) {
            match payload.map_err(|e| e.to_string())? {
                Payload::StartSection { .. } => return Err("Wasm start function forbidden".into()),
                Payload::ImportSection(s) if s.count() != 0 => {
                    return Err("Wasm imports forbidden".into());
                }
                _ => {}
            }
        }
        let module = Module::new(&self.engine, bytes).map_err(|e| e.to_string())?;
        match module.get_export("memory") {
            Some(ExternType::Memory(m)) if !m.is_64() => {
                if m.minimum() > MAX_INITIAL_MEMORY_BYTES / 65536 {
                    return Err("Wasm initial memory exceeds 2 MiB".into());
                }
            }
            _ => return Err("pc-v1 requires an exported wasm32 memory named 'memory'".into()),
        }
        signature(&module, "pc_alloc", &[ValType::I32], ValType::I32)?;
        let loaded = Arc::new(Loaded {
            linker: Linker::new(&self.engine),
            module,
            limits,
        });
        // Fail the load on oversized initial memory, invalid data segments, etc.
        loaded.instantiate()?;
        Ok(WasmModule {
            loaded,
            runtime: self.clone(),
        })
    }
}

fn signature(
    module: &Module,
    name: &str,
    params: &[ValType],
    result: ValType,
) -> Result<(), String> {
    match module.get_export(name) {
        Some(ExternType::Func(ty)) if ty.params() == params && ty.results() == [result] => Ok(()),
        _ => Err(format!("missing or incompatible {ABI} export '{name}'")),
    }
}

struct Loaded {
    linker: Linker<StoreLimits>,
    module: Module,
    limits: WasmLimits,
}

impl Loaded {
    fn instantiate(&self) -> Result<(Store<StoreLimits>, Instance), String> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.memory_bytes)
            .memories(1)
            .tables(1)
            .table_elements(4096)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(self.module.engine(), limits);
        store.limiter(|limits| limits);
        store
            .set_fuel(self.limits.fuel)
            .map_err(|e| e.to_string())?;
        let instance = self
            .linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| format!("cannot instantiate Wasm module: {e}"))?;
        Ok((store, instance))
    }

    fn call(&self, name: &str, args: &[FunctionValue]) -> Result<FunctionResult, String> {
        let input = codec::encode(args, self.limits.input_bytes)?;
        let (mut store, instance) = self.instantiate()?;
        let memory = instance
            .get_memory(&store, "memory")
            .ok_or("missing memory")?;
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "pc_alloc")
            .map_err(|e| e.to_string())?;
        let func = instance
            .get_typed_func::<(i32, i32), i64>(&store, name)
            .map_err(|e| e.to_string())?;
        let len = input.len() as i32;
        let ptr = alloc
            .call(&mut store, len)
            .map_err(|e| format!("pc_alloc: {e}"))?;
        memory
            .write(&mut store, ptr as u32 as usize, &input)
            .map_err(|_| "pc_alloc returned an invalid input range")?;
        let out = func
            .call(&mut store, (ptr, len))
            .map_err(|e| format!("{name}: {e}"))? as u64;
        let offset = (out >> 32) as usize;
        let size = out as u32 as usize;
        if size > self.limits.output_bytes {
            return Err("Wasm output exceeds byte limit".into());
        }
        let data = memory
            .data(&store)
            .get(offset..)
            .and_then(|tail| tail.get(..size))
            .ok_or("invalid Wasm output range")?;
        codec::decode(data)
    }
}

#[derive(Clone)]
pub struct WasmModule {
    // A queued job owns the compiled code but must not own its own pool.
    loaded: Arc<Loaded>,
    runtime: WasmRuntime,
}

impl WasmModule {
    /// Only exports explicitly selected by the host become commands.
    pub fn function(&self, export: &str) -> Result<PureFunctionRef, String> {
        self.function_with_execution(export, WasmExecution::default())
    }

    pub fn function_with_execution(
        &self,
        export: &str,
        execution: WasmExecution,
    ) -> Result<PureFunctionRef, String> {
        signature(
            &self.loaded.module,
            export,
            &[ValType::I32, ValType::I32],
            ValType::I64,
        )?;
        Ok(Arc::new(WasmFunction {
            module: self.clone(),
            name: export.to_owned(),
            execution,
        }))
    }
}

struct WasmFunction {
    module: WasmModule,
    name: String,
    execution: WasmExecution,
}

#[async_trait::async_trait]
impl PureFunction for WasmFunction {
    async fn invoke(&self, args: Vec<FunctionValue>) -> Result<FunctionResult, String> {
        let runtime = &self.module.runtime;
        let permit = runtime.acquire()?;
        if matches!(self.execution, WasmExecution::Inline) {
            let _running = match (&runtime.workers, &runtime.group) {
                (Some(pool), Some(group)) => Some(pool.try_inline(group)?),
                _ => None,
            };
            return self.module.loaded.call(&self.name, &args);
        }
        let module = self.module.loaded.clone();
        let name = self.name.clone();
        let timeout = Duration::from_millis(module.limits.worker_timeout_ms);
        runtime
            .run_worker(permit, timeout, move || module.call(&name, &args))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_function(runtime: &WasmRuntime, limits: WasmLimits) -> PureFunctionRef {
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (data (i32.const 0) "\92\c3\c0")
            (func (export "pc_alloc") (param i32) (result i32) i32.const 16)
            (func (export "f") (param i32 i32) (result i64) i64.const 3)
        )"#,
        )
        .unwrap();
        runtime.load(&wasm, limits).unwrap().function("f").unwrap()
    }

    #[tokio::test]
    async fn busy_runtime_rejects_without_queueing() {
        for runtime in [
            WasmRuntime::new(1).unwrap(),
            WasmRuntime::with_dedicated_workers(1, 1).unwrap(),
        ] {
            let worker = test_function(&runtime, WasmLimits::default());
            let inline = runtime
                .clone()
                .load(
                    &wat::parse_str(include_str!("../tests/functions.wat")).unwrap(),
                    WasmLimits::default(),
                )
                .unwrap()
                .function_with_execution("state", WasmExecution::Inline)
                .unwrap();
            let _busy = runtime.permits.try_acquire().unwrap();
            for f in [worker, inline] {
                assert!(f.invoke(vec![]).await.unwrap_err().contains("concurrency"));
            }
        }
    }

    #[test]
    fn queued_worker_times_out_and_releases_capacity() {
        let executor = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        executor.block_on(async {
            let runtime = WasmRuntime::new(1).unwrap();
            let f = test_function(
                &runtime,
                WasmLimits {
                    worker_timeout_ms: 5,
                    ..Default::default()
                },
            );
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = wait.recv();
            });
            ready.await.unwrap();
            // Saturating Tokio's blocking pool must not delay dedicated calls.
            let private = WasmRuntime::with_dedicated_workers(1, 1).unwrap();
            let isolated = test_function(&private, WasmLimits::default());
            assert_eq!(
                isolated.invoke(vec![]).await.unwrap(),
                FunctionResult::Success(FunctionValue::Null)
            );
            let result = f.invoke(vec![]).await;
            release.send(()).unwrap();
            blocker.await.unwrap();
            assert!(result.unwrap_err().contains("timed out"));
            // Flush the blocking queue before checking the cancelled job's permit.
            tokio::task::spawn_blocking(|| {}).await.unwrap();
            assert_eq!(runtime.permits.available_permits(), 1);
            let next = test_function(&runtime, WasmLimits::default());
            assert_eq!(
                next.invoke(vec![]).await.unwrap(),
                FunctionResult::Success(FunctionValue::Null)
            );
        });
    }
}
