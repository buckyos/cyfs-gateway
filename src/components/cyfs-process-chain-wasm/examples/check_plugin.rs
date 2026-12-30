//! Validate a third-party Core Wasm plugin with the real host, without Gateway.
//! cargo run -p cyfs-process-chain-wasm --example check_plugin -- plugin.wasm cases.json
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use cyfs_process_chain::{FunctionResult, FunctionValue as V, OrderedStringMap};
use cyfs_process_chain_wasm::{ABI, MAX_MODULE_BYTES, WasmLimits, WasmModule, WasmRuntime};
use serde::Deserialize;
use serde_json::Value;
use wasmparser::{ExternalKind, Parser, Payload};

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

// The original SDK checker intentionally accepts partial suites. A distribution
// must exercise every business export, including helpers exposed by accident.
fn package_exports(bytes: &[u8], cases: &[Case]) -> Result<u64, Box<dyn std::error::Error>> {
    let mut exports = BTreeSet::new();
    let mut initial_bytes = 0;
    for section in Parser::new(0).parse_all(bytes) {
        match section? {
            Payload::ExportSection(items) => {
                for item in items {
                    let export = item?;
                    if export.kind == ExternalKind::Func && export.name != "pc_alloc" {
                        exports.insert(export.name);
                    }
                }
            }
            Payload::MemorySection(items) => {
                for item in items {
                    initial_bytes = item?.initial * 65536;
                }
            }
            _ => {}
        }
    }
    let covered: BTreeSet<_> = cases
        .iter()
        .filter(|c| matches!(c.expect, Expected::Ok(_)))
        .map(|c| c.export.as_str())
        .collect();
    if exports != covered {
        return Err(
            format!("Wasm exports {exports:?} differ from successful cases {covered:?}").into(),
        );
    }
    Ok(initial_bytes)
}

async fn run(
    wasm: &Path,
    cases: &Path,
    limits: Option<WasmLimits>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut bytes = Vec::new();
    File::open(wasm)?
        .take(MAX_MODULE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let runtime = WasmRuntime::new(1)?;
    let module = runtime.load(&bytes, limits.unwrap_or_default())?;
    let cases: Vec<Case> = serde_json::from_reader(File::open(cases)?)?;
    if cases.is_empty() {
        return Err("provide at least one export test".into());
    }
    if limits.is_some() {
        println!("initial memory: {} bytes", package_exports(&bytes, &cases)?);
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
    let (wasm, cases, limits) = match args.as_slice() {
        [wasm, cases] => (wasm, cases, None),
        [wasm, cases, flag, limits] if flag == "--package-limits" => (
            wasm,
            cases,
            Some(serde_json::from_str(
                limits.to_str().ok_or("invalid limits")?,
            )?),
        ),
        _ => {
            return Err(
                "usage: check_plugin <module.wasm> <cases.json> [--package-limits <json>]".into(),
            );
        }
    };
    run(Path::new(wasm), Path::new(cases), limits).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_requires_success_for_every_export_except_allocator() {
        let bytes = wat::parse_str(
            r#"(module (memory (export "memory") 2)
            (func (export "pc_alloc")) (func (export "a")) (func (export "b")))"#,
        )
        .unwrap();
        let mut cases = vec![
            Case {
                export: "a".into(),
                args: vec![],
                expect: Expected::Ok(false.into()),
            },
            Case {
                export: "b".into(),
                args: vec![],
                expect: Expected::Err("x".into()),
            },
        ];
        assert!(package_exports(&bytes, &cases).is_err());
        cases[1].expect = Expected::Ok(Value::Null);
        assert_eq!(package_exports(&bytes, &cases).unwrap(), 131072);
    }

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
