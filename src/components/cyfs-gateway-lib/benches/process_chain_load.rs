//! Closed-loop service times without allocator instrumentation or network I/O.
mod support;

use cyfs_process_chain::ProcessChainLibExecutor;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

async fn measure(name: &str, exec: Arc<ProcessChainLibExecutor>, workers: usize, runs: usize) {
    let ready = Arc::new(Barrier::new(workers + 1));
    let start = Arc::new(Barrier::new(workers + 1));
    let mut tasks = JoinSet::new();
    for _ in 0..workers {
        let (exec, ready, start) = (exec.clone(), ready.clone(), start.clone());
        tasks.spawn(async move {
            let mut samples = Vec::with_capacity(runs);
            for _ in 0..128 {
                black_box(exec.fork().execute_lib().await.unwrap());
            }
            ready.wait().await;
            start.wait().await;
            for _ in 0..runs {
                let now = Instant::now();
                black_box(exec.fork().execute_lib().await.unwrap());
                samples.push(now.elapsed().as_nanos() as u64);
            }
            (Instant::now(), samples)
        });
    }
    let mut samples = Vec::with_capacity(workers * runs);
    // Fail instead of waiting forever if a worker panics during warmup.
    tokio::time::timeout(std::time::Duration::from_secs(10), ready.wait())
        .await
        .expect("load workers failed to warm up");
    let begin = Instant::now();
    start.wait().await;
    let mut last = begin;
    while let Some(task) = tasks.join_next().await {
        let (end, part) = task.unwrap();
        last = last.max(end);
        samples.extend(part);
    }
    let rate = samples.len() as f64 / last.duration_since(begin).as_secs_f64();
    samples.sort_unstable();
    let percentile = |n: usize| samples[(samples.len() * n).div_ceil(100) - 1];
    println!(
        "{name},{workers},{},{rate:.0},{},{}",
        samples.len(),
        percentile(50),
        percentile(99)
    );
}

fn main() {
    log::set_max_level(log::LevelFilter::Off);
    let runs = if std::env::args().any(|s| s == "--test") {
        32
    } else {
        50_000
    };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let env = support::environment(&dir).await;
            println!("case,workers,requests,requests_per_sec,p50_ns,p99_ns");
            for (name, script) in [("forward", support::SINGLE), ("route", support::ROUTE)] {
                let exec = Arc::new(support::link(&env, script, support::DECISION).await);
                for workers in [1, 4] {
                    measure(name, exec.clone(), workers, runs).await;
                }
            }
        });
}
