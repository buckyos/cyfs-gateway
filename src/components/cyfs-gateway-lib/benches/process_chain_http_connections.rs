//! Fixed-rate HTTP over persistent TCP loopback connections with optional bursts.
//! cargo bench -p cyfs-gateway-lib --bench process_chain_http_connections -- --help
#[path = "support/backlog.rs"]
mod backlog;
#[path = "support/connections.rs"]
mod connections;
#[allow(dead_code)]
#[path = "support/rate.rs"]
mod rate;
#[allow(dead_code)]
#[path = "support/requests.rs"]
mod requests;

use backlog::{Completion, Schedule, backlog, cooldown};
use clap::{Arg, ArgAction, Command, value_parser};
use connections::{Config, Run, placement::Placement};
use std::{collections::HashMap, time::Duration};

fn ns(d: Duration) -> u64 {
    d.as_nanos().try_into().unwrap()
}

fn report(c: Config, run: Run, high: u64, placement: &Placement, intervals: [Option<u32>; 2]) {
    let samples = &run.samples;
    let schedule = c.schedule;
    let stop = ns(schedule.due(schedule.runs));
    let last = samples.iter().map(|s| ns(s.end - run.start)).max().unwrap();
    let completions: Vec<_> = samples
        .iter()
        .map(|s| Completion {
            due: ns(s.due - run.start),
            end: ns(s.end - run.start),
        })
        .collect();
    let mut recovery = Vec::new();
    let mut censored = 0;
    for conn in 0..c.connections {
        let stream: Vec<_> = completions
            .iter()
            .skip(conn)
            .step_by(c.connections)
            .copied()
            .collect();
        let events = backlog(&stream, stop, high);
        recovery.extend(events.recovery);
        censored += events.censored;
    }
    let peak = backlog(&completions, stop, high).peak;
    let recovery_count = recovery.len();
    let mut recovery_stat = [String::new(), String::new(), String::new()];
    if !recovery.is_empty() {
        recovery.sort_unstable();
        recovery_stat =
            [50, 90, 100].map(|p| recovery[(recovery_count * p).div_ceil(100) - 1].to_string());
    }
    let mut burst_fields = String::from(",,,,,,");
    if let Some(t) = schedule.cooldown() {
        let cleared = cooldown(&completions, ns(t), stop, high / 2);
        let third = samples.len() / 3;
        let from = ns(schedule.due(third));
        let until = ns(t);
        let finished = completions
            .iter()
            .filter(|r| (from..until).contains(&r.end))
            .count();
        let burst_rps = finished as f64 * 1e9 / (until - from) as f64;
        let pending = completions[..2 * third]
            .iter()
            .filter(|r| r.end >= until)
            .count();
        let tail =
            |a: &[Completion]| rate::percentiles(a.iter().map(|r| r.end - r.due).collect())[2];
        burst_fields = format!(
            "{},{},{},{},{},{burst_rps:.0},{pending}",
            cleared.map_or(String::new(), |n| n.to_string()),
            u8::from(cleared.is_none()),
            tail(&completions[..third]),
            tail(&completions[third..2 * third]),
            tail(&completions[2 * third..])
        );
    }
    let total = rate::percentiles(completions.iter().map(|r| r.end - r.due).collect());
    let mut conn_counts = vec![0usize; c.connections];
    let mut worker_counts = HashMap::new();
    // Decompose the same tail requests, never add independent percentiles.
    let mut tail_time = [0u128; 5];
    let mut tail_total = 0u128;
    let mut over = 0;
    let mut count = 0;
    for (s, r) in samples.iter().zip(&completions) {
        let elapsed = r.end - r.due;
        over += usize::from(elapsed > high);
        if elapsed >= total[2] {
            count += 1;
            tail_total += u128::from(elapsed);
            tail_time[0] += (s.queued - s.due).as_nanos();
            tail_time[1] += (s.sent - s.queued).as_nanos();
            if let Some(handler) = s.handler {
                tail_time[2] += (handler.start - s.sent).as_nanos();
                tail_time[3] += (handler.end - handler.start).as_nanos();
                tail_time[4] += (s.end - handler.end).as_nanos();
                *worker_counts.entry(handler.worker).or_insert(0usize) += 1;
            }
            conn_counts[s.id % c.connections] += 1;
        }
    }
    let share = |max: usize| 100.0 * max as f64 / count as f64;
    let protocol = if c.h2 { "h2" } else { "h1" };
    let actual = samples.len() as f64 * 1e9 / last as f64;
    print!(
        "{},{protocol},{},{},{},{},{},{},{},{actual:.0},{}",
        c.case,
        c.connections,
        c.limit(),
        c.workers,
        c.clients,
        samples.len(),
        schedule.rate,
        schedule.burst.unwrap_or(0),
        run.max_inflight
    );
    let quant = |f: fn(&connections::Sample) -> Duration| {
        rate::percentiles(samples.iter().map(|s| ns(f(s))).collect())
    };
    let print_quant = |[p50, p99, p999]: [u64; 3]| print!(",{p50},{p99},{p999}");
    print_quant(quant(|s| s.queued - s.due));
    print_quant(quant(|s| s.sent - s.queued));
    if c.handler_timing {
        print_quant(quant(|s| s.handler.unwrap().start - s.sent));
        print_quant(quant(|s| {
            let h = s.handler.unwrap();
            h.end - h.start
        }));
        print_quant(quant(|s| s.end - s.handler.unwrap().end));
    } else {
        for _ in 0..3 {
            print!(",,,");
        }
    }
    print_quant(total);
    let worker_share = worker_counts
        .values()
        .max()
        .map(|&n| format!("{:.2}", share(n)))
        .unwrap_or_default();
    print!(
        ",{high},{over},{count},{:.2},{worker_share},{peak},{recovery_count},{censored},{},{},{burst_fields}",
        share(*conn_counts.iter().max().unwrap()),
        recovery_stat.join(","),
        last.saturating_sub(stop)
    );
    for (i, stage) in tail_time.iter().enumerate() {
        if i < 2 || c.handler_timing {
            print!(",{:.2}", 100.0 * *stage as f64 / tail_total as f64);
        } else {
            print!(",");
        }
    }
    print!(",{}", u8::from(c.handler_timing));
    let n = samples.len() as u64;
    for stats in [run.gateway.scheduler, run.client.scheduler, run.producer] {
        if let Some([cpu, wait]) = stats {
            print!(",{},{}", cpu / n, wait / n);
        } else {
            print!(",,");
        }
    }
    for stats in [run.gateway.tokio, run.client.tokio] {
        if let Some([busy, parks]) = stats {
            print!(",{},{}", busy / n, parks);
        } else {
            print!(",,");
        }
    }
    let order = placement
        .order
        .iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join("|");
    let [gateway, client] = intervals.map(|i| i.map(|x| x.to_string()).unwrap_or_default());
    print!(",{},{order},{gateway},{client}", placement.mode);
    let roundtrip = quant(|s| s.end - s.sent);
    print_quant(roundtrip);
    let (count, shares) = connections::roundtrip_tail(samples, Duration::from_nanos(roundtrip[2]));
    print!(",{count}");
    if let Some([ingress, handler, response]) = shares {
        println!(",{ingress:.2},{handler:.2},{response:.2}");
    } else {
        println!(",,,");
    }
}

fn connection_details(
    out: &mut dyn std::io::Write,
    config: Config,
    run: &Run,
    high: u64,
) -> std::io::Result<()> {
    let proto = if config.h2 { "h2" } else { "h1" };
    let sched = config.schedule;
    let stop = ns(sched.due(sched.runs));
    let burst = sched.burst.unwrap_or(0);
    for conn in 0..config.connections {
        let samples = || run.samples.iter().skip(conn).step_by(config.connections);
        let events: Vec<_> = samples()
            .map(|s| Completion {
                due: ns(s.due - run.start),
                end: ns(s.end - run.start),
            })
            .collect();
        let mut peak = &events[0];
        let mut streak = 0;
        let mut longest = 0;
        for e in &events {
            if e.end - e.due > peak.end - peak.due {
                peak = e;
            }
            streak = if e.end - e.due > high { streak + 1 } else { 0 };
            longest = longest.max(streak);
        }
        let rtt = rate::percentiles(samples().map(|s| ns(s.end - s.sent)).collect());
        let over = samples().filter(|s| ns(s.end - s.sent) > high).count();
        let total = rate::percentiles(events.iter().map(|e| e.end - e.due).collect());
        let pending = backlog(&events, stop, high);
        let drain = events
            .iter()
            .map(|e| e.end)
            .max()
            .unwrap()
            .saturating_sub(stop);
        write!(
            out,
            "{},{proto},{},{},{},{burst},{conn},{},{high},{},{},{},{},{},{},{longest},{},{over},{drain}",
            config.case,
            config.connections,
            config.limit(),
            sched.rate,
            events.len(),
            total[2],
            peak.end - peak.due,
            peak.due,
            pending.peak,
            pending.recovery.len(),
            pending.censored,
            rtt[2]
        )?;
        if config.h2 {
            writeln!(out, ",,,,,,,,")?;
        } else {
            let p = backlog::serial_peak(
                samples().map(|s| [s.due, s.queued, s.sent, s.end].map(|t| ns(t - run.start))),
                high,
            );
            assert_eq!(p.elapsed, p.producer + p.submit + p.roundtrip);
            writeln!(
                out,
                ",{},{},{},{},{},{},{},{}",
                p.count,
                p.elapsed,
                p.producer,
                p.submit,
                p.roundtrip,
                p.longest_roundtrip,
                p.capped_peak,
                p.immediate_peak
            )?;
        }
    }
    Ok(())
}

fn main() {
    log::set_max_level(log::LevelFilter::Off);
    let number = |name: &'static str| {
        Arg::new(name)
            .long(name)
            .value_parser(value_parser!(u32).range(1..))
    };
    let rates = value_parser!(u32).range(1..=1_000_000_000);
    let cases = clap::builder::PossibleValuesParser::new(requests::HANDLERS.iter().map(|h| h.0));
    let mut app = Command::new("process_chain_http_connections")
        .about(concat!(
            "Persistent loopback HTTP/1.1 or cleartext HTTP/2. ",
            "One busy-waiting producer, separate client and server runtimes."
        ))
        .arg(
            Arg::new("protocol")
                .long("protocol")
                .value_delimiter(',')
                .default_value("h1,h2")
                .value_parser(["h1", "h2"]),
        )
        .arg(
            Arg::new("case")
                .long("case")
                .value_delimiter(',')
                .default_value("http_route")
                .value_parser(cases),
        )
        .arg(
            number("connections")
                .default_value("4")
                .help("Persistent TCP connections per case"),
        )
        .arg(
            number("streams")
                .default_value("8")
                .help("Concurrent requests per HTTP/2 connection. HTTP/1.1 always uses one"),
        )
        .arg(
            number("workers")
                .default_value("4")
                .help("Gateway Tokio workers"),
        )
        .arg(
            number("clients")
                .default_value("3")
                .help("Client Tokio workers"),
        )
        .arg(
            Arg::new("affinity").long("affinity")
                .value_parser(["free", "producer", "group", "worker"])
                .default_value("free")
                .help("Linux CPU placement: free, separate producer, separate pools, or pin each worker"),
        )
        .arg(
            Arg::new("cpu-order").long("cpu-order")
                .value_parser(value_parser!(usize)).value_delimiter(',')
                .help("One distinct allowed CPU per gateway worker, then client workers, then producer. Defaults to the first allowed CPUs"),
        )
        .arg(number("gateway-interval").help("Gateway Tokio event_interval in tasks (default: runtime setting)"))
        .arg(number("client-interval").help("Client Tokio event_interval in tasks (default: runtime setting)"))
        .arg(
            number("runs")
                .default_value("32768")
                .help("Measured requests per case"),
        )
        .arg(
            number("rate")
                .value_delimiter(',')
                .value_parser(rates)
                .default_value("30000")
                .help("Total arrivals/s, comma-separated"),
        )
        .arg(
            number("burst-rate")
                .value_parser(rates)
                .help("Override arrivals/s during the middle third of requests"),
        )
        .arg(
            number("threshold-us")
                .default_value("1000")
                .help("Age of oldest pending request, recovery at half this age"),
        )
        .arg(
            Arg::new("connection-details")
                .long("connection-details")
                .value_name("NEW_CSV")
                .help("Save per-connection queue and serial H1 peak statistics after each run"),
        )
        .arg(
            Arg::new("no-handler-timing")
                .long("no-handler-timing")
                .action(ArgAction::SetTrue)
                .help("Bypass the server timing wrapper and ID header. Leave handler fields blank"),
        )
        .arg(
            Arg::new("test")
                .long("test")
                .action(ArgAction::SetTrue)
                .help("Smoke run with 256 requests per case"),
        )
        .arg(
            Arg::new("bench")
                .long("bench")
                .action(ArgAction::SetTrue)
                .hide(true),
        );
    let args = app.clone().get_matches();
    let value = |key: &str| *args.get_one::<u32>(key).unwrap() as usize;
    let runs = if args.get_flag("test") {
        256
    } else {
        value("runs")
    };
    let cpus = args
        .get_many::<usize>("cpu-order")
        .map(|it| it.copied().collect())
        .unwrap_or_default();
    let mode = args.get_one::<String>("affinity").unwrap();
    let placement =
        Placement::new(mode, cpus, value("workers"), value("clients")).unwrap_or_else(|msg| {
            app.error(clap::error::ErrorKind::ValueValidation, msg)
                .exit()
        });
    let intervals =
        ["gateway-interval", "client-interval"].map(|k| args.get_one::<u32>(k).copied());
    let connections = value("connections");
    let burst = args.get_one::<u32>("burst-rate").copied();
    if runs < connections || (burst.is_some() && runs < 3) {
        app.error(
            clap::error::ErrorKind::ValueValidation,
            "need at least one request per connection and per phase",
        )
        .exit();
    }
    use std::io::Write;
    let mut details = args.get_one::<String>("connection-details").map(|path| {
        let mut file = std::fs::File::create_new(path).unwrap_or_else(|e| {
            app.error(clap::error::ErrorKind::Io,format!("cannot create {path}: {e}")).exit()
        });
        writeln!(file,"case,protocol,connections,streams,rate,burst_rate,connection,requests,threshold_ns,total_p999_ns,max_total_ns,peak_due_ns,peak_outstanding,recovered,censored,longest_over_threshold,roundtrip_p999_ns,roundtrip_over_threshold,drain_ns,busy_requests,busy_ns,busy_producer_ns,busy_submit_ns,busy_roundtrip_ns,busy_max_roundtrip_ns,capped_rtt_peak_ns,immediate_submit_peak_ns").unwrap();
        file
    });
    print!(
        "case,protocol,connections,streams,workers,clients,requests,rate,burst_rate,requests_per_sec,max_inflight_per_conn"
    );
    for field in [
        "producer",
        "client_queue",
        "ingress",
        "handler",
        "response",
        "total",
    ] {
        print!(",{field}_p50_ns,{field}_p99_ns,{field}_p999_ns");
    }
    println!(
        ",threshold_ns,over_threshold,tail_count,tail_conn_peak_pct,tail_worker_peak_pct,peak_outstanding,recovered,censored,recovery_p50_ns,recovery_p90_ns,recovery_max_ns,drain_ns,cooldown_ns,cooldown_censored,before_p999_ns,burst_p999_ns,after_p999_ns,burst_completions_per_sec,outstanding_at_cooldown,tail_producer_pct,tail_client_queue_pct,tail_ingress_pct,tail_handler_pct,tail_response_pct,handler_timing,gateway_cpu_ns_per_req,gateway_runqueue_ns_per_req,client_cpu_ns_per_req,client_runqueue_ns_per_req,producer_cpu_ns_per_req,producer_runqueue_ns_per_req,gateway_busy_ns_per_req,gateway_parks,client_busy_ns_per_req,client_parks,affinity,cpu_order,gateway_interval,client_interval,roundtrip_p50_ns,roundtrip_p99_ns,roundtrip_p999_ns,roundtrip_tail_count,roundtrip_tail_ingress_pct,roundtrip_tail_handler_pct,roundtrip_tail_response_pct"
    );
    for name in args.get_many::<String>("case").unwrap() {
        let case = requests::HANDLERS.iter().find(|h| h.0 == name).unwrap().0;
        for proto in args.get_many::<String>("protocol").unwrap() {
            for &rate in args.get_many::<u32>("rate").unwrap() {
                let config = Config {
                    case,
                    h2: proto == "h2",
                    handler_timing: !args.get_flag("no-handler-timing"),
                    connections,
                    streams: value("streams"),
                    workers: value("workers"),
                    clients: value("clients"),
                    schedule: Schedule { runs, rate, burst },
                };
                let run = connections::measure(config, &placement, intervals);
                let high = value("threshold-us") as u64 * 1000;
                if let Some(file) = &mut details {
                    connection_details(file, config, &run, high).expect("write connection details");
                }
                report(config, run, high, &placement, intervals);
            }
        }
    }
}
