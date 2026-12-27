use super::{Clock, latency, memory};
use cyfs_process_chain::{
    CollectionValue, HookPoint, HookPointEnv, MemoryMapCollection, ProcessChainLibExecutor,
};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Instant;

// Independent oracle. Four hits spanning the table, two internal misses, two
// external hosts. Only the path length changes between short and long.
pub fn cases(case: &str) -> Vec<(&'static str, String, String)> {
    assert!(matches!(case, "short" | "long" | "rules"));
    [0, 10, 21, 31, 32, 33, 5, 28]
        .into_iter()
        .enumerate()
        .map(|(i, id)| {
            let host = if i < 6 {
                "shop.example.org"
            } else {
                "outside.example.net"
            };
            let prefix = if case == "rules" {
                format!("/svc{id:02}/")
            } else if id < 32 {
                "/api/".to_string()
            } else {
                "/cart/".to_string()
            };
            let expected = if i >= 4 {
                "web".into()
            } else if case == "rules" {
                prefix.clone()
            } else {
                "api".into()
            };
            let path = if case == "long" {
                format!("{prefix}{}", "x".repeat(4096 - prefix.len()))
            } else {
                format!("{prefix}items/42")
            };
            (host, path, expected)
        })
        .collect()
}

pub fn export(case: &str) -> &'static str {
    if case == "rules" { "rules" } else { "short" }
}

fn programs(case: &str) -> (String, String) {
    let name = export(case);
    let mut dsl = r#"ends-with $REQ.host ".example.org" || return --from lib "web";"#.to_owned();
    let mut js = format!(
        r#"function {name}(ctx, host, path) {{
        if (!host.endsWith(".example.org")) return {{state:true, result:"web"}};
    "#
    );
    if case == "rules" {
        dsl.push_str("local p=$REQ.path;");
        for id in 0..32 {
            let prefix = format!("/svc{id:02}/");
            dsl.push_str(&format!(
                r#"starts-with $p "{prefix}" && return --from lib "{prefix}";"#
            ));
            js.push_str(&format!(
                r#"if (path.startsWith("{prefix}")) return {{state:true,result:"{prefix}"}};"#
            ));
        }
    } else {
        dsl.push_str(r#"starts-with $REQ.path "/api/" && return --from lib "api";"#);
        js.push_str(r#"if (path.startsWith("/api/")) return {state:true, result:"api"};"#);
    }
    dsl.push_str(r#"return --from lib "web";"#);
    js.push_str(r#"return {state:true, result:"web"}; }"#);
    (dsl, js)
}

type Input = (CollectionValue, String);
async fn inputs(case: &str) -> Vec<Input> {
    let mut rows = Vec::new();
    for (host, path, want) in cases(case) {
        let req = MemoryMapCollection::new_ref();
        req.insert("host", CollectionValue::String(host.into()))
            .await
            .unwrap();
        req.insert("path", CollectionValue::String(path))
            .await
            .unwrap();
        rows.push((CollectionValue::Map(req), want));
    }
    rows
}

async fn verify(exec: &ProcessChainLibExecutor, (req, want): &Input) {
    let fork = exec.fork();
    fork.global_env().create("REQ", req.clone()).await.unwrap();
    let result = fork.execute_lib().await.unwrap();
    assert!(result.as_control().is_some_and(|c| c.is_return_from_lib()));
    assert!(
        matches!(result.value_ref(),CollectionValue::String(s) if s==want),
        "expected {want}, got {result:?}"
    );
}

async fn batch(exec: &Arc<ProcessChainLibExecutor>, data: &[Arc<Vec<Input>>], n: usize) -> Value {
    assert_eq!(n % (data.len() * 8), 0);
    let per_lane = n / data.len();
    let mut tasks = tokio::task::JoinSet::new();
    let start = Clock::start();
    for (id, rows) in data.iter().enumerate() {
        let exec = exec.clone();
        let rows = rows.clone();
        tasks.spawn(async move {
            let mut samples = Vec::with_capacity(per_lane);
            for i in 0..per_lane {
                let row = &rows[(i + id) % rows.len()];
                let t = Instant::now();
                verify(&exec, row).await;
                samples.push(t.elapsed().as_nanos() as u64);
            }
            samples
        });
    }
    let mut results = Vec::new();
    while let Some(batch) = tasks.join_next().await {
        results.push(batch.unwrap())
    }
    let mut metrics = start.finish(n);
    metrics["latency"] = latency(results.into_iter().flatten().collect());
    metrics
}

pub async fn run(backend: &str, case: &str, lanes: usize, n: usize, guest: &str) -> Value {
    assert!([1, 4].contains(&lanes));
    let mut data = Vec::new();
    for _ in 0..lanes {
        data.push(Arc::new(inputs(case).await));
    }
    let (dsl, js) = programs(case);
    let name = export(case);
    let body = if backend == "dsl" {
        dsl
    } else {
        format!("return --from lib $(call {name} $REQ.host $REQ.path);")
    };
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[{body}]]></block></process_chain></root>"#
    );
    let before = memory();
    let bytes = if backend.starts_with("wasm-") {
        std::fs::read(guest).unwrap()
    } else {
        vec![]
    };
    let t = Instant::now();
    let env = HookPointEnv::new("bench", Default::default());
    #[cfg(feature = "bench-internals")]
    let env = if backend.starts_with("wasm-") {
        env.with_execution_limits(cyfs_process_chain::ExecutionLimits {
            max_function_calls: Some(16),
        })
    } else {
        env
    };
    #[cfg(feature = "bench-internals")]
    let mut collector = None;
    match backend {
        "dsl" => (),
        "js" => env.register_js_external_command(name, js).await.unwrap(),
        #[cfg(feature = "bench-internals")]
        backend if backend.starts_with("wasm-") => {
            use cyfs_process_chain_wasm::WasmExecution;
            let runtime = super::wasm::runtime(backend);
            if std::env::var_os("CYFS_BENCH_RECORD").is_some() {
                collector = Some(runtime.metrics());
            }
            let module = runtime.load(&bytes, Default::default()).unwrap();
            let mode = if backend == "wasm-inline" {
                WasmExecution::Inline
            } else {
                WasmExecution::Worker
            };
            env.register_pure_function(name, module.function_with_execution(name, mode).unwrap())
                .unwrap();
        }
        _ => panic!("invalid backend {backend}"),
    }
    std::hint::black_box(&bytes);
    let hook = HookPoint::new("bench");
    hook.load_process_chain_lib("policy", 0, &xml)
        .await
        .unwrap();
    let linked = env.link_hook_point(&hook).await.unwrap();
    let exec = Arc::new(linked.prepare_exec_lib("policy").unwrap());
    let load_us = t.elapsed().as_secs_f64() * 1e6;
    let t = Instant::now();
    verify(&exec, &data[0][0]).await;
    let first_us = t.elapsed().as_secs_f64() * 1e6;
    batch(&exec, &data, 256 * lanes).await;
    let warm = memory();
    let hot = batch(&exec, &data, n).await;
    #[cfg(feature = "bench-internals")]
    if let Some(metrics) = collector {
        super::observe::verify(
            &metrics,
            n + 256 * lanes + 1,
            backend != "wasm-inline",
            None,
        );
    }
    json!({"backend":backend,"case":case,"lanes":lanes,"load_us":load_us,"first_us":first_us,
           "before":before,"warm":warm,"after":memory(),"hot":hot})
}
