//! Independent processes, real executor forks and verified outputs.
//! See run.py for the reproducible Linux measurement protocol.
#[cfg(feature = "bench-internals")]
mod observe;
#[cfg(feature = "bench-internals")]
mod wasm;
mod workload;

use serde_json::{Value, json};
use std::time::Instant;

fn memory() -> Value {
    let smaps = std::fs::read_to_string("/proc/self/smaps_rollup").expect("Linux smaps_rollup");
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let field = |s: &str, key: &str| -> u64 {
        s.lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    };
    json!({
        "rss_kib": field(&smaps,"Rss:"),
        "anon_kib": field(&smaps,"Anonymous:"),
        "peak_rss_kib": field(&status,"VmHWM:"),
        "threads": field(&status, "Threads:")
    })
}

#[cfg(target_os = "linux")]
fn cpu_ns() -> u64 {
    let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: the clock writes the entire timespec on success.
    let time = unsafe {
        assert_eq!(
            libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, ts.as_mut_ptr()),
            0
        );
        ts.assume_init()
    };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

#[cfg(not(target_os = "linux"))]
fn cpu_ns() -> u64 {
    panic!("extension_cost uses Linux process accounting")
}

struct Clock(Instant, u64);
impl Clock {
    fn start() -> Self {
        Self(Instant::now(), cpu_ns())
    }
    fn finish(self, n: usize) -> Value {
        let wall = self.0.elapsed().as_nanos() as f64;
        let cpu = (cpu_ns() - self.1) as f64;
        json!({"count":n, "wall_ms":wall/1e6, "ops_s":n as f64*1e9/wall,
               "cpu_us":cpu/n as f64/1e3,"cores":cpu/wall})
    }
}

fn latency(mut ns: Vec<u64>) -> Value {
    ns.sort_unstable();
    let percentile = |p: usize| ns[(ns.len() * p).div_ceil(100) - 1] as f64 / 1e3;
    json!({"p50_us":percentile(50usize), "p95_us":percentile(95), "p99_us":percentile(99)})
}

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    // Cargo may launch every harness-free bench during an all-targets test.
    // Only run.py supplies the mode, sample counts and compiled guest path.
    if args.first().is_none_or(|arg| arg.starts_with('-')) {
        eprintln!("Use benches/extension_cost/run.py --out <new-file.jsonl> to run the comparison");
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let output = runtime.block_on(async {
        match args[0].as_str() {
            "chain" => {
                workload::run(
                    &args[1],
                    &args[2],
                    args[3].parse().unwrap(),
                    args[4].parse().unwrap(),
                    &args[5],
                )
                .await
            }
            #[cfg(feature = "bench-internals")]
            "observe" => observe::run(&args[1..]).await,
            #[cfg(feature = "bench-internals")]
            "phases" => {
                wasm::phases(
                    &args[1],
                    args[2].parse().unwrap(),
                    &args[3],
                    args.get(4).map(String::as_str),
                )
                .await
            }
            #[cfg(feature = "bench-internals")]
            "stress" => {
                wasm::stress(
                    &args[1],
                    args[2].parse().unwrap(),
                    args.get(3).map(String::as_str),
                )
                .await
            }
            other => panic!("unknown mode {other}"),
        }
    });
    println!("{output}");
}
