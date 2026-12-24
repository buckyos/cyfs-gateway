use criterion::{Criterion, black_box, criterion_group, criterion_main};
use cyfs_gateway_lib::{Forward, ForwardPlan};
use cyfs_process_chain::{CollectionValue, HookPoint, HookPointEnv, MemoryMapCollection};
use std::sync::Arc;
use tokio::runtime::Builder;

// Only execute the script and produce its forwarding decision. No sockets or upstream I/O.
fn bench_forward(c: &mut Criterion) {
    log::set_max_level(log::LevelFilter::Off);
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut group = c.benchmark_group("forward");
    let env = HookPointEnv::new("forward_bench", dir.path().to_owned());
    env.register_external_command("forward", Arc::new(Box::new(Forward::new())))
        .unwrap();
    let url = "tcp:///127.0.0.1:31000";
    rt.block_on(async {
        let map = MemoryMapCollection::new_ref();
        map.insert(url, CollectionValue::String("1".into()))
            .await
            .unwrap();
        env.hook_point_env()
            .create("POOL", CollectionValue::Map(map))
            .await
            .unwrap();
        env.hook_point_env()
            .create("TARGET", CollectionValue::String(url.into()))
            .await
            .unwrap();
    });

    for (name, script) in [
        ("single", r#"forward "tcp:///127.0.0.1:31000";"#),
        ("dynamic", "forward $TARGET;"),
        ("map", "forward round_robin --map $POOL;"),
        (
            "round_robin",
            r#"forward round_robin "tcp:///127.0.0.1:31000" "tcp:///127.0.0.1:31001";"#,
        ),
        (
            "group",
            r#"forward round_robin --force-group --next-upstream "error,timeout" --tries 2 "tcp:///127.0.0.1:31000" "tcp:///127.0.0.1:31001";"#,
        ),
    ] {
        let hook = HookPoint::new(name);
        let xml = format!(
            r#"<root><process_chain id="main"><block id="entry"><![CDATA[{script}]]></block></process_chain></root>"#
        );
        rt.block_on(hook.load_process_chain_lib(name, 0, &xml))
            .unwrap();
        let link = || async { env.link_hook_point(&hook).await.unwrap() };
        let linked = rt.block_on(link());
        let exec = linked.prepare_exec_lib(name).unwrap();
        let result = rt.block_on(exec.fork().execute_lib()).unwrap();
        assert!(
            result
                .as_control()
                .is_some_and(|cmd| cmd.is_return_from_lib())
        );
        let value = result.value_ref().as_str().unwrap();
        if name == "group" {
            let parts = shlex::split(value).unwrap();
            assert_eq!(parts[0], "forward-group");
            let plan = ForwardPlan::decode(&parts[1]).unwrap();
            assert_eq!(plan.candidates.len(), 2);
            assert!(plan.candidates.iter().any(|node| node.url == url));
            assert_eq!(plan.next_upstream.tries, 2);
            group.bench_function("link_group", |b| b.to_async(&rt).iter(link));
        } else {
            assert_eq!(value, format!(r#"forward "{url}""#));
        }
        group.bench_function(name, |b| {
            b.to_async(&rt).iter(|| async {
                black_box(exec.fork().execute_lib().await.unwrap());
            });
        });
    }
    group.finish();
}

criterion_group!(forward, bench_forward);
criterion_main!(forward);
