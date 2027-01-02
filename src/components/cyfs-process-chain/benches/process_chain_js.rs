//! Closed-loop latency through a linked process-chain and one shared JS worker.
//! Each client waits for its reply. Registration, linking and warmup are excluded.
//! --js-stats appends JS counters and mean timings for the measured window only.
use std::sync::Arc;
use std::time::Instant;

use clap::{Arg, ArgAction, Command, value_parser};
use cyfs_process_chain::{
    CollectionValue, HookPoint, HookPointEnv, JsCommandStats, JsRuntimeStats,
    ProcessChainLibExecutor,
};
use tokio::{sync::Barrier, task::JoinSet};

const HOST: &str = "node.buckyos.com";
const CASES: &[&str] = &[
    "native",
    "registered",
    "bool",
    "equal",
    "env",
    "glob",
    "rotate8",
    "rotate64",
];

async fn prepare(
    case: &str,
    stats: Option<&JsRuntimeStats>,
) -> (HookPointEnv, ProcessChainLibExecutor) {
    let env = HookPointEnv::new("bench-js", std::env::temp_dir());
    env.hook_point_env()
        .create("HOST", CollectionValue::String(HOST.into()))
        .await
        .unwrap();
    if case != "native" {
        let body = match case {
            "registered" | "bool" => "return true;".to_owned(),
            "equal" => format!("return host === '{HOST}';"),
            "env" => "return ctx.env().get('HOST') === host;".to_owned(),
            "glob" => "return shExpMatch(host, '*.buckyos.com');".to_owned(),
            "rotate8" | "rotate64" => {
                let count = if case == "rotate8" { 8 } else { 64 };
                format!(
                    "return shExpMatch(host, '{{node,unused' + (n++ % {count}) + '}}.buckyos.com');"
                )
            }
            _ => unreachable!(),
        };
        env.register_js_external_command_with_stats(
            "check_host",
            format!("let n = 0; function check_host(ctx,host) {{ {body} }}"),
            stats,
        )
        .await
        .unwrap();
    }
    let command = match case {
        "native" | "registered" => r#"match --no-ignore-case $HOST "*.buckyos.com""#,
        _ => "call check_host $HOST",
    };
    let xml = format!(
        r#"<root><process_chain id="main"><block id="entry"><![CDATA[
        {command} && return --from lib "matched";
        return --from lib "miss";
    ]]></block></process_chain></root>"#
    );
    let hook = HookPoint::new("js");
    hook.load_process_chain_lib("route", 0, &xml).await.unwrap();
    let exec = env
        .link_hook_point(&hook)
        .await
        .unwrap()
        .prepare_exec_lib("route")
        .unwrap();
    (env, exec)
}

fn snapshot(stats: &JsRuntimeStats, case: &str) -> JsCommandStats {
    let mut snapshot = stats.snapshot();
    if case == "native" {
        assert!(snapshot.commands.is_empty());
        return JsCommandStats::default();
    }
    snapshot.commands.remove("check_host").unwrap()
}

async fn run(case: &str, clients: usize, runs: usize, enabled: bool) {
    let stats = enabled.then(JsRuntimeStats::default);
    let (_env, exec) = prepare(case, stats.as_ref()).await;
    let exec = Arc::new(exec);
    for _ in 0..128 {
        assert_eq!(exec.fork().execute_lib().await.unwrap().value(), "matched");
    }
    let warmup = stats.as_ref().map(|s| snapshot(s, case));
    let ready = Arc::new(Barrier::new(clients + 1));
    let start = Arc::new(Barrier::new(clients + 1));
    let mut jobs = JoinSet::new();
    for i in 0..clients {
        let (ready, start, exec) = (ready.clone(), start.clone(), exec.clone());
        jobs.spawn(async move {
            let count = runs / clients + usize::from(i < runs % clients);
            let mut samples = Vec::with_capacity(count);
            ready.wait().await;
            start.wait().await;
            for _ in 0..count {
                let begin = Instant::now();
                let result = exec.fork().execute_lib().await.unwrap();
                samples.push(begin.elapsed().as_nanos() as u64);
                assert_eq!(result.value(), "matched");
            }
            (Instant::now(), samples)
        });
    }
    let mut samples = Vec::with_capacity(runs);
    ready.wait().await;
    let begin = Instant::now();
    start.wait().await;
    let mut last = begin;
    while let Some(job) = jobs.join_next().await {
        let (end, part) = job.unwrap();
        last = last.max(end);
        samples.extend(part);
    }
    assert_eq!(samples.len(), runs);
    samples.sort_unstable();
    let rank = |permille: usize| samples[(runs * permille).div_ceil(1000) - 1];
    let rps = runs as f64 / (last - begin).as_secs_f64();
    let mut row = format!(
        "{case},{clients},{runs},{rps:.1},{},{},{},{}",
        rank(500),
        rank(990),
        rank(999),
        samples.last().unwrap()
    );
    if let (Some(stats), Some(before)) = (stats.as_ref(), warmup) {
        let after = snapshot(stats, case);
        let calls = after.calls - before.calls;
        let expected = if matches!(case, "native" | "registered") {
            0
        } else {
            runs as u64
        };
        assert_eq!(calls, expected);
        assert_eq!(after.errors, 0);
        let mean = |total: u64| total.checked_div(calls).unwrap_or(0);
        let wait = mean(after.queue_wait.total_ns - before.queue_wait.total_ns);
        let exec = mean(after.execution.total_ns - before.execution.total_ns);
        row.push_str(&format!(
            ",{calls},{},{},{wait},{exec}",
            after.errors - before.errors,
            after.exceptions - before.exceptions
        ));
    }
    println!("{row}");
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    log::set_max_level(log::LevelFilter::Off);
    let args = Command::new("process_chain_js")
        .arg(
            Arg::new("bench")
                .long("bench")
                .hide(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("js-stats")
                .long("js-stats")
                .action(ArgAction::SetTrue)
                .help("Collect per-command statistics and check JS call counts"),
        )
        .arg(Arg::new("test").long("test").action(ArgAction::SetTrue))
        .arg(
            Arg::new("case")
                .long("case")
                .value_delimiter(',')
                .value_parser(clap::builder::PossibleValuesParser::new(
                    CASES.iter().copied(),
                )),
        )
        .arg(
            Arg::new("clients")
                .long("clients")
                .value_delimiter(',')
                .value_parser(value_parser!(u32).range(1..=256))
                .default_value("1,8"),
        )
        .arg(
            Arg::new("runs")
                .long("runs")
                .value_parser(value_parser!(u32).range(1..=10_000_000))
                .default_value("8192"),
        )
        .get_matches();
    let cases = args
        .get_many::<String>("case")
        .map(|cases| cases.map(String::as_str).collect::<Vec<_>>())
        .unwrap_or_else(|| CASES.to_vec());
    let runs = if args.get_flag("test") {
        257
    } else {
        *args.get_one::<u32>("runs").unwrap() as usize
    };
    let enabled = args.get_flag("js-stats");
    let extra = if enabled {
        ",js_calls,js_errors,js_exceptions,js_mean_queue_ns,js_mean_exec_ns"
    } else {
        ""
    };
    println!("case,clients,requests,requests_per_sec,p50_ns,p99_ns,p999_ns,max_ns{extra}");
    for &clients in args.get_many::<u32>("clients").unwrap() {
        assert!(
            clients as usize <= runs,
            "each client needs at least one request"
        );
        for &case in &cases {
            run(case, clients as usize, runs, enabled).await;
        }
    }
}
