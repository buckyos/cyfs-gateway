use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use cyfs_gateway_lib::{CollectionConfig, CollectionType, GlobalCollectionManager, JsonMap};
use cyfs_process_chain::{MapCollection, MapCollectionRef};
use serde_json::json;
use std::fs;
use tokio::runtime::Builder;

// Model the six accesses on a node_gateway service request. Unrelated routes grow
// with the number of nodes. The lookup keys and the returned values stay fixed.
async fn read_route(
    node: &MapCollectionRef,
    apps: &MapCollectionRef,
    services: &MapCollectionRef,
) -> Result<(), String> {
    black_box(node.get("this_node_id").await?);
    black_box(node.get("this_zone_host").await?);
    black_box(apps.peek("_").await?);
    black_box(services.peek("demo").await?);
    black_box(services.get("demo").await?);
    black_box(services.peek("demo").await?);
    Ok(())
}

fn bench_json_map(c: &mut Criterion) {
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gateway.json");
    let mut group = c.benchmark_group("json_map");
    for count in [50, 900] {
        let mut routes = json!({});
        for i in 0..count {
            routes[format!("n{i}")] = json!({
                "default": {"url": format!("rtcp://n{i}.example.test"), "backup": "false"}
            });
        }
        let data = json!({
            "node_info": {"this_node_id": "local", "this_zone_host": "example.test"},
            "app_info": {},
            "service_info": {"demo": {"selector": {"local": {"port": "31000", "weight": "100"}}}},
            "routes": routes,
            "node_route_map": {},
            "trust_key": {}
        });
        fs::write(&path, data.to_string()).unwrap();
        let configs = ["node_info", "app_info", "service_info"]
            .map(|name| CollectionConfig {
                name: name.to_owned(),
                collection_type: CollectionType::JsonMap,
                file_path: Some(format!("{}#{name}", path.display())),
                only_read_file: true,
                data: None,
            })
            .into();
        let manager = runtime
            .block_on(GlobalCollectionManager::create(configs))
            .unwrap();
        let node = manager.get_map("node_info").unwrap();
        let apps = manager.get_map("app_info").unwrap();
        let services = manager.get_map("service_info").unwrap();
        let writable = runtime
            .block_on(JsonMap::load_from(path.to_str().unwrap()))
            .unwrap();

        runtime.block_on(async {
            assert_eq!(
                node.get("this_node_id").await.unwrap().unwrap().to_string(),
                "local"
            );
            assert_eq!(
                node.get("this_zone_host")
                    .await
                    .unwrap()
                    .unwrap()
                    .to_string(),
                "example.test"
            );
            assert!(apps.peek("_").await.unwrap().is_none());
            assert_eq!(
                services.peek("demo").await.unwrap().unwrap().get_type(),
                "Map"
            );
            assert!(writable.contains_key("node_info").await.unwrap());
        });

        group.bench_function(BenchmarkId::new("read_only_route", count), |b| {
            b.to_async(&runtime).iter(|| async {
                read_route(&node, &apps, &services).await.unwrap();
            });
        });
        group.bench_function(BenchmarkId::new("writable_lookup", count), |b| {
            b.to_async(&runtime).iter(|| async {
                black_box(writable.len().await.unwrap());
                black_box(writable.contains_key("service_info").await.unwrap());
                black_box(writable.get("node_info").await.unwrap());
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_json_map);
criterion_main!(benches);
