//! Bounded CPU workload for benches/gateway_mix. Return the actual result
//! so the HTTP chain can distinguish a completed call from a skipped one.
use cyfs_process_chain_wasm_sdk::export_functions;

fn score((path,): (String,)) -> Result<String, String> {
    let mut value = path.len() as u32;
    for step in 0..500_000 {
        value = value.wrapping_mul(33).wrapping_add(step ^ (value >> 16));
    }
    Ok(value.to_string())
}

export_functions!(score);
