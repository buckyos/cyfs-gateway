//! Hand-written pc-v1 wire values are independent of the SDK encoder.
#![cfg(not(target_arch = "wasm32"))]

use cyfs_process_chain_wasm_sdk::{ABI, export_functions};

fn version() -> Result<i64, &'static str> {
    Ok(1)
}

fn legacy_zero(_: [(); 0]) -> Result<bool, String> {
    Ok(false)
}

fn legacy((s,): (String,)) -> Result<String, String> {
    Err(s)
}

fn echo(value: &str) -> Result<&str, &'static str> {
    Ok(value)
}

fn add(a: i64, b: i64) -> Result<i64, &'static str> {
    Ok(a + b)
}

fn optional(value: Option<bool>) -> Result<Option<bool>, &'static str> {
    Ok(value)
}

fn reject() -> Result<(), [i64; 2]> {
    Err([1, 2])
}

export_functions!(
    version(),
    legacy_zero,
    legacy,
    echo(value),
    add(a, b),
    optional(value),
    reject()
);

#[test]
fn matches_pc_v1_vectors_for_both_calling_styles() {
    assert_eq!(ABI, "pc-v1");
    assert_eq!(pc_exports::version(&[0x90]), [0x92, 0xc3, 1]);
    assert_eq!(pc_exports::legacy_zero(&[0x90]), [0x92, 0xc3, 0xc2]);
    assert_eq!(pc_exports::legacy(b"\x91\xa3bad"), b"\x92\xc2\xa3bad");
    assert_eq!(pc_exports::echo(b"\x91\xa3GET"), b"\x92\xc3\xa3GET");
    assert_eq!(pc_exports::add(&[0x92, 7, 0xff]), [0x92, 0xc3, 6]);
    assert_eq!(pc_exports::optional(&[0x91, 0xc0]), [0x92, 0xc3, 0xc0]);
    assert_eq!(pc_exports::reject(&[0x90]), [0x92, 0xc2, 0x92, 1, 2]);
}

#[test]
fn invalid_arguments_stay_a_business_error() {
    let invalid = b"\x92\xc2\xb1invalid arguments";
    for input in [
        b"".as_slice(),
        &[0xc0],
        &[0x90],
        &[0x92, 1],
        &[0x92, 1, 0xc3],
        &[0x93, 1, 2, 3],
        &[0xc4, 2, 1, 2],
    ] {
        assert_eq!(pc_exports::add(input), invalid);
    }
    assert_eq!(pc_exports::version(&[0x91, 0]), invalid);
    assert_eq!(pc_exports::echo(b"\x91\xa1\xff"), invalid);
}
