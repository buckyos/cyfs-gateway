//! Closed-loop service times without allocator instrumentation.
//! Default: Tokio task load. --threads: dedicated workers and HTTP handlers.
//! --http / --http4: longer, isolated HTTP handlers with one or four workers.
//! --duplex: isolated HTTP/1.1 routes over persistent in-process connections.
//! --dispatch: time literal and dynamic commands on a single dedicated worker.
//! --scale extends --threads to 1/2/4/8/16. --loopback opts into local sockets.
#[path = "support/http1.rs"]
mod http1;
#[path = "support/requests.rs"]
mod requests;
mod support;

use cyfs_gateway_lib::{HttpServer, ServerManager};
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
    report(name, workers, samples, last.duration_since(begin));
}

fn report(name: &str, workers: usize, mut samples: Vec<u64>, elapsed: std::time::Duration) {
    let rate = samples.len() as f64 / elapsed.as_secs_f64();
    samples.sort_unstable();
    let per_mille = |n: usize| samples[(samples.len() * n).div_ceil(1000) - 1];
    println!(
        "{name},{workers},{},{rate:.0},{},{},{}",
        samples.len(),
        per_mille(500),
        per_mille(990),
        per_mille(999)
    );
}

// Use one current-thread runtime per OS thread for a second view of
// cross-core contention, independent of Tokio's multi-thread scheduler.
fn threads<T>(name: &str, workers: usize, runs: usize, run: impl AsyncFn() -> T + Sync) {
    let gate = Barrier::new(workers);
    let mut samples = Vec::with_capacity(workers * runs);
    let elapsed = std::thread::scope(|scope| {
        let tasks: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            let mut part = Vec::with_capacity(runs);
                            for _ in 0..128 {
                                drop(black_box(run().await));
                            }
                            tokio::time::timeout(std::time::Duration::from_secs(10), gate.wait())
                                .await
                                .expect("worker failed to warm up");
                            let begin = Instant::now();
                            for _ in 0..runs {
                                let now = Instant::now();
                                drop(black_box(run().await));
                                part.push(now.elapsed().as_nanos() as u64);
                            }
                            (begin, Instant::now(), part)
                        })
                })
            })
            .collect();
        let (first, last) = tasks
            .into_iter()
            .map(|task| {
                let (begin, end, mut part) = task.join().unwrap();
                samples.append(&mut part);
                (begin, end)
            })
            .reduce(|(a, b), (c, d)| (a.min(c), b.max(d)))
            .unwrap();
        last.duration_since(first)
    });
    report(name, workers, samples, elapsed);
}

async fn run_threads(smoke: bool, scale: bool) {
    let dir = tempfile::tempdir().unwrap();
    let env = support::environment(&dir).await;
    let manager = Arc::new(ServerManager::new());
    let workers: &[usize] = if scale { &[1, 2, 4, 8, 16] } else { &[1, 4] };
    for (name, script) in [("forward", support::SINGLE), ("route", support::ROUTE)] {
        let exec = support::link(&env, script, support::DECISION).await;
        for &n in workers {
            threads(
                &format!("thread_{name}"),
                n,
                if smoke { 32 } else { 40_000 },
                async || exec.fork().execute_lib().await.unwrap(),
            );
        }
    }
    let base = support::link(&env, requests::FIXED, "redirect https://example.com/path").await;
    let runs = if smoke { 16 } else { 8_000 };
    threads("http_request", 1, runs, async || requests::request());
    threads("http_map", 1, runs, async || {
        requests::setup(&base, false).await
    });
    threads("http_register", 1, runs, async || {
        requests::setup(&base, true).await
    });
    run_handlers(&manager, workers, runs).await;
}

async fn run_handlers(manager: &Arc<ServerManager>, workers: &[usize], runs: usize) {
    for &(name, script, post, location) in requests::HANDLERS {
        let server = requests::checked_handler(manager, script, post, location).await;
        for &n in workers {
            threads(name, n, runs, async || {
                server
                    .serve_request(requests::request(), requests::info())
                    .await
                    .unwrap()
            });
        }
    }
}

fn main() {
    log::set_max_level(log::LevelFilter::Off);
    let flag = |name| std::env::args().any(|s| s == name);
    let smoke = flag("--test");
    println!("case,workers,requests,requests_per_sec,p50_ns,p99_ns,p999_ns");
    if flag("--threads")
        || flag("--scale")
        || flag("--loopback")
        || flag("--duplex")
        || flag("--dispatch")
        || flag("--http")
        || flag("--http4")
        || smoke
    {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                if flag("--dispatch") || smoke {
                    let dir = tempfile::tempdir().unwrap();
                    let env = support::environment(&dir).await;
                    for (name, exec) in support::dispatch_cases(&env).await {
                        threads(name, 1, if smoke { 32 } else { 40_000 }, async || {
                            exec.fork().execute_lib().await.unwrap()
                        });
                    }
                }
                if flag("--threads") || flag("--scale") || smoke {
                    run_threads(smoke, flag("--scale")).await;
                    if !flag("--duplex") {
                        http1::measure(smoke, false).await;
                    }
                } else if flag("--http") || flag("--http4") {
                    let workers = if flag("--http4") { 4 } else { 1 };
                    run_handlers(&Arc::new(ServerManager::new()), &[workers], 32_000).await;
                }
                if flag("--duplex") {
                    http1::measure_duplex(if smoke { 8 } else { 64_000 }).await;
                }
                if flag("--loopback") {
                    http1::measure(smoke, true).await;
                }
            });
        if !smoke {
            return;
        }
    }
    let runs = if smoke { 32 } else { 50_000 };
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let env = support::environment(&dir).await;
            for (name, script) in [("forward", support::SINGLE), ("route", support::ROUTE)] {
                let exec = Arc::new(support::link(&env, script, support::DECISION).await);
                for workers in [1, 4] {
                    measure(name, exec.clone(), workers, runs).await;
                }
            }
        });
}
