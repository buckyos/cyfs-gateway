//! Validate a third-party Core Wasm plugin with the real host, without Gateway.
//! cargo run -p cyfs-process-chain-wasm --example check_plugin -- plugin.wasm cases.json
use std::fs::File;
use std::io::Read;
use std::path::Path;

use cyfs_process_chain::{FunctionResult, FunctionValue as V, OrderedStringMap};
use cyfs_process_chain_wasm::{ABI, MAX_MODULE_BYTES, WasmModule, WasmRuntime};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    export: String,
    args: Vec<Value>,
    expect: Expected,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Expected {
    Ok(Value),
    Err(Value),
}

fn value(input: Value) -> Result<V, String> {
    Ok(match input {
        Value::Null => V::Null,
        Value::Bool(v) => V::Bool(v),
        Value::String(s) => V::String(s),
        Value::Number(n) if n.is_f64() => V::Float(n.as_f64().unwrap()),
        Value::Number(n) => V::Int(n.as_i64().ok_or_else(|| format!("{n} is outside i64"))?),
        Value::Array(items) => V::List(items.into_iter().map(value).collect::<Result<_, _>>()?),
        Value::Object(map) => {
            let mut fields = OrderedStringMap::new();
            for (key, item) in map {
                fields.insert(key, value(item)?);
            }
            V::Map(fields)
        }
    })
}

async fn check(module: &WasmModule, case: Case) -> Result<(), String> {
    let function = module.function(&case.export)?;
    let input = case.args.into_iter().map(value).collect::<Result<_, _>>()?;
    let expected = match case.expect {
        Expected::Ok(v) => FunctionResult::Success(value(v)?),
        Expected::Err(v) => FunctionResult::Error(value(v)?),
    };
    let actual = function
        .invoke_classified(input)
        .await
        .map_err(|e| format!("{}: {}", e.kind.as_str(), e.message))?;
    if expected != actual {
        return Err(format!("expected {expected:?}, got {actual:?}"));
    }
    Ok(())
}

async fn run(wasm: &Path, cases: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    File::open(wasm)?
        .take(MAX_MODULE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let runtime = WasmRuntime::new(1)?;
    let module = runtime.load(&bytes, Default::default())?;
    let cases: Vec<Case> = serde_json::from_reader(File::open(cases)?)?;
    if cases.is_empty() {
        return Err("provide at least one export test".into());
    }
    let count = cases.len();
    for (i, case) in cases.into_iter().enumerate() {
        let label = format!("case {} ({})", i + 1, case.export);
        check(&module, case)
            .await
            .map_err(|e| format!("{label}: {e}"))?;
    }
    println!("{ABI}: {count} cases passed for {}", wasm.display());
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let [wasm, cases] = args.as_slice() else {
        return Err("usage: check_plugin <module.wasm> <cases.json>".into());
    };
    run(Path::new(wasm), Path::new(cases)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn checker_distinguishes_values_business_errors_and_host_failures() {
        let module = WasmRuntime::new(1)
            .unwrap()
            .load(
                &wat::parse_str(include_str!("../tests/functions.wat")).unwrap(),
                Default::default(),
            )
            .unwrap();
        let case = |export: &str, expect| Case {
            export: export.to_owned(),
            args: vec![],
            expect,
        };
        check(&module, case("negative", Expected::Ok(false.into())))
            .await
            .unwrap();
        check(&module, case("business", Expected::Err("bad".into())))
            .await
            .unwrap();
        for name in [
            "business", "negative", "missing", "bad_ptr", "trap", "wrong",
        ] {
            assert!(
                check(&module, case(name, Expected::Ok("bad".into())))
                    .await
                    .is_err()
            );
        }
        assert!(value(Value::from(u64::MAX)).is_err());
    }
}
