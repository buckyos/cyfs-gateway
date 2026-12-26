use std::path::PathBuf;

use cyfs_process_chain::{
    ExecutionLimits,
    FunctionResult::{Error, Success},
    FunctionValue::{self as V, Bool, Int, String as Text},
    HookPoint, HookPointEnv, OrderedStringMap,
};
use cyfs_process_chain_wasm::{WasmExecution, WasmLimits, WasmModule, WasmRuntime};

const LIB: &str = r#"(module
    (memory (export "memory") 1)
    (global $count (mut i32) (i32.const 0))
    (data (i32.const 0) "\92\c3\00")
    (data (i32.const 8) "\92\c3\c2")
    (data (i32.const 16) "\92\c2\a3bad")
    (data (i32.const 1022) "\92\c3")
    (func (export "pc_alloc") (param i32) (result i32) i32.const 1024)
    (func (export "state") (param i32 i32) (result i64)
        (global.set $count (i32.add (global.get $count) (i32.const 1)))
        (i32.store8 (i32.const 2) (i32.add (global.get $count) (i32.load8_u (i32.const 2))))
        i64.const 3)
    (func (export "negative") (param i32 i32) (result i64) i64.const 0x800000003)
    (func (export "business") (param i32 i32) (result i64) i64.const 0x1000000006)
    (func (export "echo_args") (param i32 i32) (result i64)
        (i64.add (i64.const 0x3fe00000002) (i64.extend_i32_u (local.get 1))))
    (func (export "spin") (param i32 i32) (result i64)
        (loop $again br $again) unreachable)
    (func (export "grow") (param i32 i32) (result i64)
        (drop (memory.grow (i32.const 1))) i64.const 3)
    (func (export "bad_ptr") (param i32 i32) (result i64) i64.const 0xffffffff00000003)
    (func (export "oversize") (param i32 i32) (result i64) i64.const 0xffffffff)
    (func (export "wrong") (result i32) i32.const 0)
)"#;

fn load(limits: WasmLimits) -> WasmModule {
    WasmRuntime::new(4)
        .unwrap()
        .load(&wat::parse_str(LIB).unwrap(), limits)
        .unwrap()
}

#[test]
fn rejects_incompatible_modules_before_linking() {
    let rt = WasmRuntime::new(1).unwrap();
    assert!(WasmRuntime::new(0).is_err());
    for wat in [
        LIB.replacen("(module", r#"(module (import "host" "log" (func))"#, 1),
        LIB.replacen("(module", "(module (func $init) (start $init)", 1),
        LIB.replace("pc_alloc", "allocate"),
        LIB.replace(
            "memory (export \"memory\") 1",
            "memory (export \"memory\") 70",
        ),
        LIB.replace("(export \"memory\")", "(export \"buffer\")"),
    ] {
        assert!(
            rt.load(&wat::parse_str(wat).unwrap(), WasmLimits::default())
                .is_err()
        );
    }
    assert!(rt.load(&[0x00, 0x61], WasmLimits::default()).is_err());
    let m = load(WasmLimits::default());
    for name in ["missing", "wrong", "pc_alloc"] {
        assert!(m.function(name).is_err());
    }
}

#[tokio::test]
async fn structured_values_and_outcomes() {
    let module = load(WasmLimits::default());
    let nested = V::Map(OrderedStringMap::from_iter([
        (
            "first".into(),
            V::List(vec![V::Null, Int(i64::MIN), Int(i64::MAX)]),
        ),
        ("tag".into(), Text("中文".into())),
    ]));
    let args = vec![V::Float(2.5), Bool(false), Int(-31), nested];
    assert_eq!(
        module
            .function("echo_args")
            .unwrap()
            .invoke(args.clone())
            .await
            .unwrap(),
        Success(V::List(args))
    );
    assert_eq!(
        module
            .function("business")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap(),
        Error(Text("bad".into()))
    );
    assert_eq!(
        module
            .function("negative")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap(),
        Success(Bool(false))
    );
}

#[tokio::test]
async fn isolated_even_after_traps() {
    let module = load(WasmLimits {
        memory_bytes: 65536,
        fuel: 10000,
        input_bytes: 8,
        ..WasmLimits::default()
    });
    let state = module.function("state").unwrap();
    let inline = module
        .function_with_execution("state", WasmExecution::Inline)
        .unwrap();
    for _ in 0..2 {
        assert_eq!(inline.invoke(vec![]).await.unwrap(), Success(Int(1)));
    }
    for name in ["spin", "grow", "bad_ptr", "oversize"] {
        assert!(
            module.function(name).unwrap().invoke(vec![]).await.is_err(),
            "{name}"
        );
        assert_eq!(state.invoke(vec![]).await.unwrap(), Success(Int(1)));
    }
    let (a, b) = tokio::join!(state.invoke(vec![]), state.invoke(vec![]));
    assert_eq!(a.unwrap(), Success(Int(1)));
    assert_eq!(b.unwrap(), Success(Int(1)));
    assert!(state.invoke(vec![Text("12345678".into())]).await.is_err());
    let invalid = LIB.replace("i32.const 1024)", "i32.const -1)");
    let m = WasmRuntime::new(1)
        .unwrap()
        .load(&wat::parse_str(invalid).unwrap(), WasmLimits::default())
        .unwrap();
    assert!(
        m.function("state")
            .unwrap()
            .invoke(vec![])
            .await
            .unwrap_err()
            .contains("input range")
    );
}

async fn chain(body: &str) -> cyfs_process_chain::ProcessChainLibExecutor {
    let m = load(WasmLimits::default());
    let env = HookPointEnv::new("wasm", PathBuf::new());
    for (name, export) in [
        ("serial", "state"),
        ("check_flag", "negative"),
        ("decline", "business"),
        ("args_of", "echo_args"),
    ] {
        env.register_pure_function(name, m.function(export).unwrap())
            .unwrap();
    }
    assert!(
        env.register_pure_function("eq", m.function("state").unwrap())
            .is_err()
    );
    assert!(
        env.register_pure_function("serial", m.function("state").unwrap())
            .is_err()
    );
    let hp = HookPoint::new("wasm");
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[
        {body}
    ]]></block></process_chain></root>"#
    );
    hp.load_process_chain_lib("lib", 0, &xml).await.unwrap();
    env.link_hook_point(&hp)
        .await
        .unwrap()
        .prepare_exec_lib("lib")
        .unwrap()
}

#[tokio::test]
async fn direct_call_substitution_and_explicit_call_share_the_adapter() {
    let exec = chain(
        r#"
        local name="v1";
        local x=$(serial);
        eq $x 1 || return --from lib "bad state";
        eq $(call serial) 1 || return --from lib "bad explicit call";
        check_flag && echo "normal result" || return --from lib "false was an error";
        eq $(check_flag) false || return --from lib "wrong bool";
        capture --value data $(args_of $name $(serial) false);
        eq $data[0] "v1" || return --from lib "wrong string";
        eq $data[1] 1 || return --from lib "wrong number";
        eq $data[2] false || return --from lib "wrong type";
        match-result $(call decline)
        err(reason)
            return --from lib $reason;
        end
    "#,
    )
    .await;
    assert_eq!(exec.execute_lib().await.unwrap().value(), "bad");
}

#[tokio::test]
async fn call_budget_is_per_fork() {
    let limits = ExecutionLimits {
        max_function_calls: Some(2),
    };
    let exec = chain("serial; check_flag; serial;")
        .await
        .with_execution_limits(limits);
    let e = exec.execute_lib().await.unwrap_err();
    assert!(e.contains("function call limit"), "{e}");
    let exec = chain("serial; check_flag;")
        .await
        .with_execution_limits(limits);
    for _ in 0..2 {
        exec.fork().execute_lib().await.unwrap();
    }
}
