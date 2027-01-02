//! In-process HTTP service at scheduled arrivals, with one queue per worker.
//! cargo bench -p cyfs-gateway-lib --bench process_chain_http_rate -- --help
#[path = "support/rate.rs"]
mod rate;
#[allow(dead_code)]
#[path = "support/requests.rs"]
mod requests;

use clap::{Arg, ArgAction, Command, value_parser};
use cyfs_gateway_lib::{HttpServer, ProcessChainHttpServer, ServerManager};
use rate::{Sample, arrival, summarize};
use std::hint::{black_box, spin_loop};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Barrier;

fn measure(
    server: &ProcessChainHttpServer,
    workers: usize,
    runs: usize,
    rate: u32,
) -> (Duration, Vec<Sample>) {
    let start = &OnceLock::new();
    let ready = &Barrier::new(workers);
    std::thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers)
            .map(|worker| {
                scope.spawn(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(async {
                            let mut part = Vec::with_capacity(runs);
                            for _ in 0..128 {
                                drop(black_box(
                                    server
                                        .serve_request(requests::request(), requests::info())
                                        .await
                                        .unwrap(),
                                ));
                            }
                            tokio::time::timeout(Duration::from_secs(10), ready.wait())
                                .await
                                .expect("HTTP workers failed to warm up");
                            let epoch =
                                *start.get_or_init(|| Instant::now() + Duration::from_millis(3));
                            // Each worker owns every Nth arrival. An overdue request
                            // retains its deadline even if the worker is far behind.
                            for i in 0..runs {
                                let due = epoch + arrival((i * workers + worker) as u64, rate);
                                while Instant::now() < due {
                                    spin_loop();
                                }
                                let begin = Instant::now();
                                drop(black_box(
                                    server
                                        .serve_request(requests::request(), requests::info())
                                        .await
                                        .unwrap(),
                                ));
                                part.push(Sample {
                                    worker,
                                    service_ns: begin.elapsed().as_nanos() as u64,
                                    wait_ns: (begin - due).as_nanos() as u64,
                                });
                            }
                            (Instant::now() - epoch, part)
                        })
                })
            })
            .collect();
        let mut samples = Vec::with_capacity(workers * runs);
        let mut elapsed = Duration::ZERO;
        for job in jobs {
            let (time, mut part) = job.join().unwrap();
            elapsed = elapsed.max(time);
            samples.append(&mut part);
        }
        (elapsed, samples)
    })
}

fn main() {
    log::set_max_level(log::LevelFilter::Off);
    let args = Command::new("process_chain_http_rate")
        .about("Scheduled HTTP handler calls without sockets. Busy-waits between requests.")
        .arg(
            Arg::new("rate")
                .long("rate")
                .value_delimiter(',')
                .default_value("200000,320000")
                .value_parser(value_parser!(u32).range(1..=1_000_000_000))
                .help("Total requests per second, comma-separated"),
        )
        .arg(
            Arg::new("workers")
                .long("workers")
                .default_value("4")
                .value_parser(value_parser!(u32).range(1..)),
        )
        .arg(
            Arg::new("runs")
                .long("runs")
                .default_value("24000")
                .value_parser(value_parser!(u32).range(1..))
                .help("Requests per worker"),
        )
        .arg(
            Arg::new("case")
                .long("case")
                .value_delimiter(',')
                .default_value("http_route,http_dynamic_return")
                .value_parser(clap::builder::PossibleValuesParser::new(
                    requests::HANDLERS.iter().map(|h| h.0),
                ))
                .help("Comma-separated handler names"),
        )
        .arg(
            Arg::new("test")
                .long("test")
                .action(ArgAction::SetTrue)
                .help("Smoke run with 32 requests per worker"),
        )
        .arg(
            Arg::new("bench")
                .long("bench")
                .action(ArgAction::SetTrue)
                .hide(true),
        )
        .get_matches();
    let workers = *args.get_one::<u32>("workers").unwrap() as usize;
    let runs = if args.get_flag("test") {
        32
    } else {
        *args.get_one::<u32>("runs").unwrap() as usize
    };
    workers.checked_mul(runs).expect("too many samples");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let manager = Arc::new(ServerManager::new());
    println!(
        "case,workers,requests,target_rps,requests_per_sec,service_p50_ns,service_p99_ns,service_p999_ns,wait_p50_ns,wait_p99_ns,wait_p999_ns,total_p50_ns,total_p99_ns,total_p999_ns,over_100us,tail_count,tail_peak_pct,tail_by_worker"
    );
    for name in args.get_many::<String>("case").unwrap() {
        let &(_, script, post, location) = requests::HANDLERS.iter().find(|h| h.0 == name).unwrap();
        let server = rt.block_on(requests::checked_handler(&manager, script, post, location));
        for &rate in args.get_many::<u32>("rate").unwrap() {
            let (elapsed, samples) = measure(&server, workers, runs, rate);
            let actual = samples.len() as f64 / elapsed.as_secs_f64();
            let d = summarize(&samples, workers);
            let count: usize = d.tail_by_worker.iter().sum();
            let peak = 100.0 * *d.tail_by_worker.iter().max().unwrap() as f64 / count as f64;
            let by_worker = d
                .tail_by_worker
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join("|");
            print!("{name},{workers},{},{rate},{actual:.0}", samples.len());
            for [p50, p99, p999] in [d.service, d.wait, d.total] {
                print!(",{p50},{p99},{p999}");
            }
            println!(",{},{count},{peak:.2},{by_worker}", d.over_100us);
        }
    }
}
