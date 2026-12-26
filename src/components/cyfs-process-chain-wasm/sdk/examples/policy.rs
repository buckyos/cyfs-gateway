//! Same two policies as the DSL and JS in benches/extension_cost.
use cyfs_process_chain_wasm_sdk::export_functions;

fn short((host, path): (String, String)) -> Result<String, String> {
    let api = host.ends_with(".example.org") && path.starts_with("/api/");
    Ok(if api { "api" } else { "web" }.into())
}

const PREFIXES: [&str; 32] = [
    "/svc00/", "/svc01/", "/svc02/", "/svc03/", "/svc04/", "/svc05/", "/svc06/", "/svc07/",
    "/svc08/", "/svc09/", "/svc10/", "/svc11/", "/svc12/", "/svc13/", "/svc14/", "/svc15/",
    "/svc16/", "/svc17/", "/svc18/", "/svc19/", "/svc20/", "/svc21/", "/svc22/", "/svc23/",
    "/svc24/", "/svc25/", "/svc26/", "/svc27/", "/svc28/", "/svc29/", "/svc30/", "/svc31/",
];

fn rules((host, path): (String, String)) -> Result<String, String> {
    if host.ends_with(".example.org") {
        for prefix in PREFIXES {
            if path.starts_with(prefix) {
                return Ok(prefix.into());
            }
        }
    }
    Ok("web".into())
}

export_functions!(short, rules);
