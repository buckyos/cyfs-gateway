use cyfs_process_chain_wasm_sdk::export_functions;

fn choose_pool((host, path): (String, String)) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err("invalid_path".into());
    }
    let pool = if host.ends_with(".example.org") && path.starts_with("/api/") {
        "api"
    } else {
        "web"
    };
    Ok(pool.into())
}

fn is_read((method,): (String,)) -> Result<bool, String> {
    Ok(matches!(method.as_str(), "GET" | "HEAD"))
}

export_functions!(choose_pool, is_read);
