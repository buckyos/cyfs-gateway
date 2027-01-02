use cyfs_gateway_lib::{BlockConfig, ProcessChainConfig, create_service_chain_executor};
use cyfs_process_chain::{CollectionValue, CommandControl, MemoryMapCollection};

#[tokio::test]
async fn web3_sni_routes_exact_hosts_and_passes_other_names_to_qa() {
    let config: serde_json::Value =
        serde_yaml_ng::from_str(include_str!("../../../web3-gateway/web3_gateway.yaml")).unwrap();
    let script =
        config["stacks"]["tls_raw_forward"]["hook_point"]["main"]["blocks"]["default"]["block"]
            .as_str()
            .unwrap();

    // Supply the probe result directly and stop at the QA boundary. No live TLS or SN.
    let (_, after_probe) = script
        .split_once("call https-sni-probe || reject;")
        .unwrap();
    let (routing, _) = after_probe
        .split_once(r#"call qa "web3_sn" "QUESTION";"#)
        .unwrap();
    let routing = routing
        .replace("{{sn_host}}", "example.test")
        .replace("{{tls_port}}", "8443");
    let chains = vec![ProcessChainConfig {
        id: "main".into(),
        priority: 1,
        blocks: vec![BlockConfig {
            id: "default".into(),
            priority: 1,
            block: format!("{routing}\nreturn --from lib $QUESTION.dest_host;"),
        }],
    }];
    let (base, _) = create_service_chain_executor(&chains, None, None, None, None)
        .await
        .unwrap();

    for (host, local) in [
        ("bns.example.test", true),
        ("sn.example.test", true),
        ("www.example.test", true),
        ("example.test", true),
        ("web3.example.test", true),
        ("other.example.test", false),
        ("SN.example.test", false),
        ("user.web3.example.test", false),
    ] {
        let exec = base.fork();
        let req = MemoryMapCollection::new_ref();
        req.insert("dest_host", CollectionValue::String(host.into()))
            .await
            .unwrap();
        req.insert(
            "source_addr",
            CollectionValue::String("127.0.0.1:12345".into()),
        )
        .await
        .unwrap();
        exec.global_env()
            .create("REQ", CollectionValue::Map(req))
            .await
            .unwrap();
        let result = exec.execute_lib().await.unwrap();
        let Some(CommandControl::Return(ret)) = result.as_control() else {
            panic!("unexpected control result for {host}: {result:?}")
        };
        if local {
            assert!(ret.level.is_block());
            assert_eq!(
                result.value(),
                "forward tcp:///:8443?proxy_protocol=v2",
                "{host}"
            );
        } else {
            assert!(ret.level.is_lib());
            assert_eq!(result.value(), host);
        }
    }
}
