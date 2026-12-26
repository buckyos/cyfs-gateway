//! Exercise the control RPC through a real TCP hook and the existing login path.
//! Use an independent control listener so polling the report adds no JS calls.
use cyfs_gateway::*;
use cyfs_gateway_lib::*;
use serde_json::{json, Value};
use std::sync::Arc;

async fn report(url: &str, token: &str) -> Value {
    kRPC::kRPC::new(url, Some(token.into()))
        .call("get_js_runtime_stats", json!({}))
        .await
        .unwrap()
}

type DataConnection = hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>;

// The default kRPC client shares connections, even across instances.
// Own the HTTP/1.1 connection explicitly so the TCP hook's lifetime is clear.
async fn connect(addr: std::net::SocketAddr) -> DataConnection {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    sender
}

async fn data_report(sender: &mut DataConnection, token: &str) -> Value {
    use http_body_util::BodyExt;
    let rpc = json!({"method":"get_js_runtime_stats","params":{},"sys":[1,token]});
    let request = http::Request::post("/")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            rpc.to_string(),
        )))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    assert!(response.status().is_success());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let reply: Value = serde_json::from_slice(&body).unwrap();
    assert!(reply["error"].is_null(), "{reply}");
    reply["result"].clone()
}

#[tokio::test]
async fn js_runtime_stats_follow_the_active_config_and_require_authentication() {
    let temp = tempfile::tempdir().unwrap();
    std::env::set_var("BUCKYOS_ROOT", temp.path());
    let script = temp.path().join("inspect_host.js");
    std::fs::write(
        &script,
        r#"function inspect_host(ctx, value) {
        return value === "private-input";
    }"#,
    )
    .unwrap();
    let listener = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (a, b) = (listener(), listener());
    let control_addr = a.local_addr().unwrap();
    let data_addr = b.local_addr().unwrap();
    let control = format!("http://{control_addr}");
    let mut config: Value = serde_yaml_ng::from_str(GATEWAY_CONTROL_SERVER_CONFIG).unwrap();
    config["stacks"]["__control_server__"]["bind"] = json!(control_addr.to_string());
    config["user_name"] = json!("test");
    config["password"] = json!("123456");
    config["js_externals"] = json!({"inspect_host": script});
    config["stacks"]["with_js"] = json!({
        "bind": data_addr.to_string(), "protocol": "tcp",
        "hook_point": {"main":{"priority":1, "blocks":{"entry":{
            "priority":1,
            "block": r#"call inspect_host "private-input" || reject; return "server __control_server__";"#
        }}}}
    });
    let parser = Arc::new(GatewayConfigParser::new(Arc::new(
        build_gateway_composition().unwrap(),
    )));
    let mut invalid = config.clone();
    invalid["js_runtime_stats"] = json!("true");
    assert!(parser.parse(invalid).is_err());

    let parsed = parser.parse(config.clone()).unwrap();
    let gateway = GatewayFactory::new(ConnectionManager::new(), parser.clone())
        .create_gateway(None, parsed.clone(), parsed)
        .await
        .unwrap();
    drop((a, b));
    gateway
        .start(GatewayParams {
            keep_tunnel: vec![],
        })
        .await
        .unwrap();
    let token = GatewayControlClient::new(control.clone(), None)
        .login("test", "123456")
        .await
        .unwrap();
    let disabled = json!({"enabled":false, "stats":null});
    assert_eq!(
        data_report(&mut connect(data_addr).await, &token).await,
        disabled
    );

    config["js_runtime_stats"] = json!(true);
    gateway
        .reload(parser.parse(config.clone()).unwrap())
        .await
        .unwrap();
    assert!(kRPC::kRPC::new(&control, None)
        .call("get_js_runtime_stats", json!({}))
        .await
        .is_err());
    let empty = report(&control, &token).await;
    assert_eq!(empty["enabled"], true);
    assert_eq!(empty["stats"]["commands"]["inspect_host"]["calls"], 0);
    let mut stream = connect(data_addr).await;
    let measured = data_report(&mut stream, &token).await;
    let command = &measured["stats"]["commands"]["inspect_host"];
    assert_eq!(command["calls"], 1);
    assert_eq!(command["errors"], 0);
    assert!(command["execution"]["total_ns"].as_u64().unwrap() > 0);
    assert!(!measured.to_string().contains("private-input"));
    assert!(!measured.to_string().contains("inspect_host.js"));
    // The TCP hook runs once per accepted connection, not once per RPC.
    let reused = data_report(&mut stream, &token).await;
    assert_eq!(reused["stats"]["commands"]["inspect_host"]["calls"], 1);
    let second = data_report(&mut connect(data_addr).await, &token).await;
    assert_eq!(second["stats"]["commands"]["inspect_host"]["calls"], 2);
    let generation = &measured["stats"]["generation"];

    let mut invalid = config.clone();
    invalid["js_externals"]["inspect_host"] = json!(temp.path().join("missing.js"));
    assert!(gateway
        .reload(parser.parse(invalid).unwrap())
        .await
        .is_err());
    let after_failure = report(&control, &token).await;
    assert_eq!(&after_failure["stats"]["generation"], generation);
    assert_eq!(
        after_failure["stats"]["commands"]["inspect_host"]["calls"],
        2
    );

    gateway
        .reload(parser.parse(config.clone()).unwrap())
        .await
        .unwrap();
    let fresh = report(&control, &token).await;
    assert_ne!(&fresh["stats"]["generation"], generation);
    assert_eq!(fresh["stats"]["commands"]["inspect_host"]["calls"], 0);

    config["js_runtime_stats"] = json!(false);
    gateway.reload(parser.parse(config).unwrap()).await.unwrap();
    assert_eq!(
        data_report(&mut connect(data_addr).await, &token).await,
        disabled
    );
}
