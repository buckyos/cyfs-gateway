//! A self-contained plugin. The crate never links a gateway or a Wasm engine.
use pc::export_functions;
use serde::{Deserialize, Serialize};

fn version() -> Result<i64, &'static str> {
    Ok(1)
}

fn strip_prefix<'a>(path: &'a str, prefix: &str) -> Result<Option<&'a str>, &'static str> {
    Ok(path.strip_prefix(prefix))
}

#[derive(Deserialize)]
struct Request {
    path: String,
    tags: Vec<String>,
    priority: Option<i64>,
}

#[derive(Serialize)]
struct Route {
    pool: &'static str,
    priority: i64,
}

#[derive(Serialize)]
struct Problem {
    code: &'static str,
}

fn route(req: Request) -> Result<Route, Problem> {
    if !req.path.starts_with('/') {
        return Err(Problem {
            code: "invalid_path",
        });
    }
    Ok(Route {
        pool: if req.tags.iter().any(|tag| tag == "preview") {
            "canary"
        } else {
            "stable"
        },
        priority: req.priority.unwrap_or(0),
    })
}

// Existing tuple-style exports can coexist with regular functions.
fn is_read((method,): (String,)) -> Result<bool, String> {
    Ok(matches!(method.as_str(), "GET" | "HEAD"))
}

export_functions!(version(), strip_prefix(path, prefix), route(req), is_read);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_prefix_is_optional() {
        assert_eq!(strip_prefix("/api/items", "/api/"), Ok(Some("items")));
        assert_eq!(strip_prefix("/", "/api/"), Ok(None));
    }
}
