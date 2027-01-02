//! Count allocations independently of timing benchmarks. Run on the current
//! thread only, with fixtures, warmup, CSV output and runtime startup excluded.
//! Pass `--check` (or `--test` for a smoke run) to check relative budgets.
#[path = "support/handoff.rs"]
mod handoff;
#[path = "support/requests.rs"]
mod requests;
mod support;

use cyfs_gateway_lib::{HttpRequestProcessChainVars, HttpServer, Server, ServerManager};
use cyfs_process_chain::{
    CollectionValue, CommandArg, CommandArgs, CommandResult, Context, ExternalCommand,
    ProcessChainLibExecutor,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::mem::size_of_val;

#[derive(Clone, Copy, Default)]
struct Counts {
    alloc: u64,
    realloc: u64,
    bytes: u64,
    largest: usize,
}

impl Counts {
    // Use a control in the same process to absorb changes to the common
    // interpreter cost. Each case sets its own allowance per request.
    fn check_budget(self, name: &str, control: Counts, runs: u32, extra: u64) {
        let calls = self.alloc + self.realloc;
        let limit = control.alloc + control.realloc + u64::from(runs) * extra;
        assert!(
            calls <= limit,
            "{name} made {calls} allocator calls over {runs} requests, budget {limit}"
        );
    }
}

thread_local! {
    static ACTIVE: Cell<Option<Counts>> = const { Cell::new(None) };
}

fn record(size: usize, realloc: bool) {
    // No locks, formatting, allocation or panicking TLS access in allocator callbacks.
    let _ = ACTIVE.try_with(|cell| {
        if let Some(mut totals) = cell.get() {
            if realloc {
                totals.realloc += 1;
            } else {
                totals.alloc += 1;
            }
            totals.bytes += size as u64;
            totals.largest = totals.largest.max(size);
            cell.set(Some(totals));
        }
    });
}

struct Meter;
// SAFETY: every allocation, resize and release is forwarded unchanged to
// System. Accounting never reads or modifies the returned memory.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size(), false);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size(), false);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size, true);
        unsafe { System.realloc(ptr, layout, size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Meter = Meter;

async fn measure<T>(name: &str, runs: u32, mut run: impl AsyncFnMut() -> T) -> Counts {
    for _ in 0..12 {
        drop(black_box(run().await));
    }
    ACTIVE.with(|cell| cell.set(Some(Counts::default())));
    for _ in 0..runs {
        drop(black_box(run().await));
    }
    let counts = ACTIVE.with(|cell| cell.take().unwrap());
    let n = f64::from(runs);
    println!(
        "{name},{runs},{:.3},{:.3},{:.3},{}",
        counts.alloc as f64 / n,
        counts.realloc as f64 / n,
        counts.bytes as f64 / n,
        counts.largest
    );
    counts
}

async fn request(name: &str, runs: u32, exec: &ProcessChainLibExecutor) -> Counts {
    measure(name, runs, async || {
        exec.fork().execute_lib().await.unwrap()
    })
    .await
}

// Keep argument evaluation measurable without URL parsing or result formatting.
struct CheckArgs;

#[async_trait::async_trait]
impl ExternalCommand for CheckArgs {
    fn check(&self, _: &CommandArgs) -> Result<(), String> {
        Ok(())
    }

    async fn exec(
        &self,
        _: &Context,
        args: &[CollectionValue],
        _: &CommandArgs,
    ) -> Result<CommandResult, String> {
        assert_eq!(args[1].as_str(), Some("api-prod.Example.com"));
        assert_eq!(args[2].as_bool(), Some(true));
        Ok(CommandResult::success())
    }
}

// Measure the cost of rendering an access record without disk I/O. The
// allocation benchmark owns its process and runs one case at a time.
struct AccessLog;

impl log::Log for AccessLog {
    fn enabled(&self, meta: &log::Metadata<'_>) -> bool {
        meta.target().ends_with("::http_server")
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            black_box(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

fn main() {
    log::set_logger(&AccessLog).unwrap();
    log::set_max_level(log::LevelFilter::Off);
    let smoke = std::env::args().any(|s| s == "--test");
    let check = smoke || std::env::args().any(|s| s == "--check");
    let runs = if smoke { 8 } else { 256 };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(run(runs, check));
}

async fn run(runs: u32, check: bool) {
    let dir = tempfile::tempdir().unwrap();
    let env = support::environment(&dir).await;
    env.register_external_command("check-args", std::sync::Arc::new(Box::new(CheckArgs)))
        .unwrap();
    let base = support::link(&env, r#"return --from lib "hit";"#, "hit").await;
    let ctx = base.context();
    let arg = CommandArg::StringLiteral("tcp:///127.0.0.1:31000".into());
    let args = [CommandArg::Literal("forward".into()), arg.clone()];
    let var = CommandArg::Var("TARGET".into());

    assert_eq!(
        var.evaluate_string(ctx).await.unwrap(),
        "tcp:///127.0.0.1:31000"
    );

    // These are outer future sizes, not sizes of heap objects behind boxes.
    eprintln!(
        "future_bytes execute_lib={} evaluate_string={} env_get={} manager_get={} evaluate_list={}",
        size_of_val(&base.fork().execute_lib()),
        size_of_val(&arg.evaluate_string(ctx)),
        size_of_val(&ctx.chain_env().get("TARGET")),
        size_of_val(&ctx.env().get("TARGET", None)),
        size_of_val(&CommandArg::evaluate_list(&args, ctx))
    );
    println!("case,runs,alloc_per_op,realloc_per_op,requested_bytes_per_op,max_request_bytes");
    let control = measure("control", runs, async || black_box(1)).await;
    assert_eq!(
        control.alloc + control.realloc,
        0,
        "measurement harness allocated"
    );
    let policy = measure("policy_read", runs, async || black_box(ctx.env()).policy()).await;
    if check {
        policy.check_budget("policy_read", control, runs, 0);
    }
    let fork = measure("fork", runs, async || base.fork()).await;
    let block = measure("fork_block", runs, async || ctx.fork_block()).await;
    let chain = measure("fork_chain", runs, async || ctx.fork_chain()).await;
    if check {
        // One shared scope state per block, plus a chain Env when needed.
        block.check_budget("fork_block", control, runs, 2);
        chain.check_budget("fork_chain", control, runs, 3);
        fork.check_budget("fork", control, runs, 6);
    }
    let strict = base.fork();
    strict
        .context()
        .env()
        .set_policy(cyfs_process_chain::ExecutionPolicy {
            missing_var: cyfs_process_chain::MissingVarPolicy::Strict,
            coercion: cyfs_process_chain::CoercionPolicy::Strict,
        });
    let strict_fork = measure("fork_strict", runs, async || strict.fork()).await;
    if check {
        strict_fork.check_budget("fork_strict", fork, runs, 0);
    }
    measure("fork_with_inputs", runs, async || {
        let fork = base.fork();
        fork.global_env()
            .create("HOST", CollectionValue::String("example.com".into()))
            .await
            .unwrap();
        fork.global_env()
            .create("PATH", CollectionValue::String("/a/b".into()))
            .await
            .unwrap();
        fork
    })
    .await;
    // Start with the usual 11 HTTP bindings. Additional script variables can
    // outgrow that hint. Measure both paths with the same prebuilt keys.
    let keys: Vec<_> = (0..64).map(|i| format!("field{i}")).collect();
    for (name, count, hint, limit) in [
        ("env_create_11", 11, 0, 19),
        ("env_create_11_reserved", 11, 11, 15),
        ("env_create_14", 14, 0, 22),
        ("env_create_14_reserved", 14, 11, 19),
        ("env_create_18", 18, 0, 28),
        ("env_create_18_reserved", 18, 11, 25),
        ("env_create_64", 64, 0, 78),
        ("env_create_64_reserved", 64, 11, 75),
    ] {
        let batch = measure(name, runs, async || {
            let env = cyfs_process_chain::Env::new(cyfs_process_chain::EnvLevel::Global, None);
            if hint > 0 {
                env.init_local_with_capacity(hint);
            }
            for key in &keys[..count] {
                assert!(env.create(key, CollectionValue::Null).await.unwrap());
            }
            env
        })
        .await;
        if check {
            batch.check_budget(name, control, runs, limit);
        }
    }

    for (name, scope, key) in [
        ("env_direct", base.hook_point_env().unwrap(), "TARGET"),
        ("env_parent", ctx.chain_env(), "TARGET"),
        ("env_missing", ctx.chain_env(), "ABSENT"),
    ] {
        let value = scope.get(key).await.unwrap();
        assert_eq!(value.is_none(), key == "ABSENT");
        let reads = measure(name, runs, async || scope.get(key).await.unwrap()).await;
        if check {
            // Only a hit needs an owned result string. Walking empty parents
            // should cost no allocations, even for a complete miss.
            reads.check_budget(name, control, runs, 1 + u64::from(value.is_some()));
        }
    }
    measure("literal_owned", runs, async || {
        arg.evaluate_string(ctx).await.unwrap()
    })
    .await;
    measure("two_args", runs, async || {
        CommandArg::evaluate_list(&args, ctx).await.unwrap()
    })
    .await;
    let var_hook = measure("var_hook", runs, async || {
        var.evaluate_string(ctx).await.unwrap()
    })
    .await;
    let return_only = request("return_only", runs, &base).await;
    if check {
        var_hook.check_budget("var_hook", control, runs, 2);
        // Four calls beyond fork for the block, execution guards and output string.
        return_only.check_budget("return_only", fork, runs, 4);
    }
    let mut expr = String::from("$HOST");
    for _ in 0..8 {
        expr = format!(r#"$(append "x" {expr})"#);
    }
    let nested = format!("return --from lib {expr};");
    let many_lines = "eq 1 1;\n".repeat(8) + r#"return --from lib "hit";"#;
    for (case, script, expected) in [
        (
            "flat_read",
            r#"return --from lib $HOST;"#,
            "api-prod.Example.com",
        ),
        (
            "path_read",
            r#"return --from lib $REQ.host;"#,
            "api-prod.Example.com",
        ),
        (
            "coalesce",
            r#"return --from lib ${REQ?.absent ?? $HOST};"#,
            "api-prod.Example.com",
        ),
        (
            "write_read",
            r#"local h=$HOST; return --from lib $h;"#,
            "api-prod.Example.com",
        ),
        (
            "grouped",
            r#"!(eq "a" "b") && return --from lib "hit";"#,
            "hit",
        ),
        ("nested", nested.as_str(), "xxxxxxxxapi-prod.Example.com"),
        ("many_lines", many_lines.as_str(), "hit"),
        (
            "static_args",
            r#"check-args "api-prod.Example.com" true && return --from lib "hit";"#,
            "hit",
        ),
        (
            "mixed_args",
            r#"check-args $HOST true && return --from lib "hit";"#,
            "hit",
        ),
        ("forward", support::SINGLE, support::DECISION),
        ("forward_dynamic", "forward $TARGET;", support::DECISION),
        ("route", support::ROUTE, support::DECISION),
        (
            "path_dynamic",
            r#"match-path $PATH $PATTERN && return --from lib "hit";"#,
            "hit",
        ),
        (
            "host_hit",
            r#"match-host $HOST "{service}-{env}.example.com" && return --from lib "hit";"#,
            "hit",
        ),
        (
            "path_positional",
            r#"match-path --capture cap $PATH "/api/{node}/{plane}/**" && return --from lib $cap[1];"#,
            "node1",
        ),
        (
            "path_named",
            r#"match-path --capture-named named $PATH "/api/{node}/{plane}/**" && return --from lib $named.plane;"#,
            "admin",
        ),
        (
            "path_both",
            r#"match-path --capture cap --capture-named named $PATH "/api/{node}/{plane}/**" && return --from lib $(append $cap[1] "|" $named.plane);"#,
            "node1|admin",
        ),
        (
            "rewrite",
            r#"local p=$PATH; rewrite-path $p "/api/{node}/{plane}/**" "/v2/{plane}/{node}/**" && return --from lib $p;"#,
            "/v2/admin/node1/dir/file",
        ),
        (
            "append",
            r#"return --from lib $(append "url:" $HOST ":" $PATH);"#,
            "url:api-prod.Example.com:/api/node1/admin/dir/file",
        ),
        (
            "predicates",
            r#"starts-with $PATH "/api/" && ends-with $HOST ".com" && eq $HOST "api-prod.Example.com" && return --from lib "hit";"#,
            "hit",
        ),
    ] {
        let exec = support::link(&env, script, expected).await;
        let counts = request(case, runs, &exec).await;
        if check {
            match case {
                "forward" => counts.check_budget(case, return_only, runs, 0),
                "flat_read" => counts.check_budget(case, return_only, runs, 1),
                "path_read" => counts.check_budget(case, return_only, runs, 3),
                // Eight literal comparisons before the same final return.
                "many_lines" => counts.check_budget(case, return_only, runs, 0),
                // A separate external command plus the same final return.
                "static_args" => counts.check_budget(case, return_only, runs, 4),
                _ => {}
            }
        }
    }
    for (name, exec) in support::dispatch_cases(&env).await {
        let counts = request(name, runs, &exec).await;
        if check {
            let extra = match name {
                "dispatch_forward" | "dispatch_call" | "dispatch_return" | "dispatch_accept"
                | "dispatch_eq8" | "dispatch_ne8" | "dispatch_oneof8" => 0,
                // A missing root borrows its name and returns an empty string.
                // Only a hit needs to allocate storage for the nonempty result.
                "dispatch_root_missing" => 0,
                "dispatch_dynamic_return" => 1,
                "dispatch_root_route" => 5,
                // One collection lookup per field. A miss allocates the
                // diagnostic prefix instead of copying the result string.
                "dispatch_dot" => 3,
                "dispatch_dot_deep" | "dispatch_dot_missing" => 4,
                "dispatch_dot_dynamic" => 10,
                "dispatch_dot_route" => 12,
                // Two template matches before the fixed forward.
                "dispatch_route" => 4,
                // Includes evaluating the target and parsing the URL at runtime.
                "dispatch_dynamic_forward" => 11,
                // One owned string and one boxed async call per dynamic comparison.
                "dispatch_dynamic_eq8" => 16,
                _ => panic!("missing allocation budget for {name}"),
            };
            counts.check_budget(name, return_only, runs, extra);
        }
    }

    // Keep the non-constant selection paths comparable with benches/forward.rs.
    let pool = cyfs_process_chain::MemoryMapCollection::new_ref();
    pool.insert(
        "tcp:///127.0.0.1:31000",
        CollectionValue::String("1".into()),
    )
    .await
    .unwrap();
    env.hook_point_env()
        .create("POOL", CollectionValue::Map(pool))
        .await
        .unwrap();
    for (case, script, extra) in [
        ("forward_map", "forward round_robin --map $POOL;", 15),
        (
            "forward_round_robin",
            r#"forward round_robin "tcp:///127.0.0.1:31000" "tcp:///127.0.0.1:31001";"#,
            4,
        ),
    ] {
        let exec = support::link(&env, script, support::DECISION).await;
        let counts = request(case, runs, &exec).await;
        if check {
            counts.check_budget(case, return_only, runs, extra);
        }
    }

    // Use the same input and request lifecycle as process_chain_load --threads.
    measure("http_request", runs, async || requests::request()).await;
    let http_map = measure("http_map", runs, async || {
        requests::setup(&base, false).await
    })
    .await;
    let http_register = measure("http_register", runs, async || {
        requests::setup(&base, true).await
    })
    .await;
    if check {
        // Full registration (five aliases, REQ_url and REQ) adds 19 calls.
        // Rebuilding a HashMap of owned alias definitions would add 17 more.
        http_register.check_budget("http_register", http_map, runs, 19);
    }
    let manager = std::sync::Arc::new(ServerManager::new());
    let mut http_return = None;
    for &(name, script, post, location) in requests::HANDLERS {
        let server = requests::checked_handler(&manager, script, post, location).await;
        let counts = measure(name, runs, async || {
            server
                .serve_request(requests::request(), requests::info())
                .await
                .unwrap()
        })
        .await;
        if check {
            // Compare with an identical request returning a fixed redirect.
            let extra = match name {
                "http_return" => {
                    http_return = Some(counts);
                    continue;
                }
                "http_dynamic_return" => 7,
                // Each of the first four reads REQ.path once. The last
                // also reads REQ.method and REQ.host.
                "http_route" => 8,
                "http_pre_post" => 44,
                "http_root_route" => 26,
                "http_root_pre_post" => 62,
                "http_dot_route" => 18,
                _ => panic!("missing HTTP allocation budget for {name}"),
            };
            counts.check_budget(
                name,
                http_return.expect("measure http_return first"),
                runs,
                extra,
            );
        }
    }

    // Exercise both ends of the request variable count distribution. Include
    // the cost of constructing StreamInfo, just like the regular handlers.
    let fixed =
        requests::checked_handler(&manager, requests::FIXED, false, requests::LOCATION).await;
    // The outer boxed future reserves enough space for the largest suspended
    // branch. Track it separately from allocator requests inside that future.
    let future = fixed.serve_request(requests::request(), requests::info());
    eprintln!(
        "future_bytes http_serve={}",
        size_of_val(future.as_ref().get_ref())
    );
    drop(future);

    // A normal redirect with query, credentials, compression and logging
    // metadata. Include building the request, just like http_return.
    let with_metadata = async || {
        let mut req = requests::request();
        *req.uri_mut() = "/api/node1/admin/dir/file?presence=yes&long=query-data-goes-here"
            .parse()
            .unwrap();
        for (name, value) in [
            ("user-agent", "Example browser agent with a longer name"),
            ("referer", "https://origin.example/path?token=dummy"),
            ("authorization", "example"),
            ("x-forwarded-for", "192.0.2.1"),
            ("accept-encoding", "gzip, br"),
        ] {
            req.headers_mut().insert(name, value.parse().unwrap());
        }
        let resp = fixed.serve_request(req, requests::info()).await.unwrap();
        assert_eq!(resp.status(), 302);
        assert_eq!(resp.headers()["location"], requests::LOCATION);
        resp
    };
    let rich = measure("http_rich_metadata", runs, &with_metadata).await;
    log::set_max_level(log::LevelFilter::Info);
    let logged = measure("http_rich_metadata_info", runs, &with_metadata).await;
    log::set_max_level(log::LevelFilter::Off);

    // Host with a port used to take the early error path in dispatch
    // normalization. An authenticated redirect also needs no delivery target.
    let port_host = measure("http_host_with_port", runs, async || {
        let mut req = requests::request();
        req.headers_mut()
            .insert("host", http::HeaderValue::from_static("example.com:8080"));
        let resp = fixed.serve_request(req, requests::info()).await.unwrap();
        assert_eq!(resp.status(), 302);
        resp
    })
    .await;
    let authenticated = requests::checked_handler(
        &manager,
        &format!("export AUTH_principal=did:bns:bob; {}", requests::FIXED),
        false,
        requests::LOCATION,
    )
    .await;
    let principal = measure("http_principal_redirect", runs, async || {
        authenticated
            .serve_request(requests::request(), requests::info())
            .await
            .unwrap()
    })
    .await;
    let reject = requests::server(&manager, "reject;", false).await;
    let rejected = measure("http_dispatch_reject", runs, async || {
        let mut req = requests::request();
        *req.uri_mut() = "/api/node1/admin/dir/file?dispatch-status=id"
            .parse()
            .unwrap();
        let resp = reject.serve_request(req, requests::info()).await.unwrap();
        assert_eq!(resp.status(), 403);
        resp
    })
    .await;

    let minimal = measure("http_no_addresses", runs, async || {
        fixed
            .serve_request(requests::request(), Default::default())
            .await
            .unwrap()
    })
    .await;
    let full_info = || cyfs_gateway_lib::StreamInfo {
        conn_src_addr: Some("127.0.0.1:9000".into()),
        real_src_addr: Some("198.51.100.7:6001".into()),
        source_mac: Some("ab:cd".into()),
        source_hostname: Some("edge".into()),
        source_online_secs: Some("123".into()),
        ..requests::info()
    };
    let full = measure("http_full_info", runs, async || {
        fixed
            .serve_request(requests::request(), full_info())
            .await
            .unwrap()
    })
    .await;

    // Keep a real consumer of all six extension fields in the budget.
    // Only the service route needs this extension. The other route reads
    // both forms of source variables directly from the request environment.
    manager
        .add_server(Server::Http(std::sync::Arc::new(handoff::Echo)))
        .unwrap();
    let echo = requests::server(&manager, r#"return --from lib "server echo";"#, false).await;
    let handoff = measure("http_source_handoff", runs, async || {
        let resp = echo
            .serve_request(requests::request(), full_info())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let vars = resp
            .extensions()
            .get::<HttpRequestProcessChainVars>()
            .unwrap();
        assert_eq!(vars.req_remote_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(vars.req_remote_port.as_deref(), Some("18081"));
        assert_eq!(vars.req_conn_remote_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(vars.req_conn_remote_port.as_deref(), Some("9000"));
        assert_eq!(vars.req_real_remote_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(vars.req_real_remote_port.as_deref(), Some("6001"));
        resp
    })
    .await;
    let source = requests::server(&manager,
        r#"return --from lib "redirect https://${REQ.source_ip}:${REQ_remote_port}/${REQ.conn_source_port}/${REQ_real_remote_ip}";"#, false).await;
    let lookup = measure("http_source_lookup", runs, async || {
        let resp = source
            .serve_request(requests::request(), full_info())
            .await
            .unwrap();
        assert_eq!(resp.status(), 302);
        assert_eq!(
            resp.headers()["location"],
            "https://127.0.0.1:18081/9000/198.51.100.7"
        );
        resp
    })
    .await;
    if check {
        let standard = http_return.unwrap();
        // Redirects share the ingress snapshot and skip both the service
        // extension and dispatch target parsing. The handoff still builds
        // the extension, including all six owned strings, exactly once.
        standard.check_budget("http_return", http_register, runs, 30);
        minimal.check_budget("http_no_addresses", http_register, runs, 15);
        full.check_budget("http_full_info", standard, runs, 27);
        handoff.check_budget("http_source_handoff", full, runs, 13);
        lookup.check_budget("http_source_lookup", full, runs, 12);
        rich.check_budget("http_rich_metadata", standard, runs, 12);
        logged.check_budget("http_rich_metadata_info", rich, runs, 4);
    }

    for n in [1, 8, 32] {
        let measure_pattern = async |case: &str, pattern: &str| {
            let script = format!(r#"match-path $PATH "{pattern}" || return --from lib "miss"; "#)
                .repeat(n)
                + r#"return --from lib "hit";"#;
            let exec = support::link(&env, &script, "hit").await;
            request(&format!("{case}_{n}"), runs, &exec).await
        };
        let exact = measure_pattern("exact", "/api/node1/admin/dir/file").await;
        let template = measure_pattern("template", "/api/{node}/{plane}/**").await;
        if check {
            // Each match reads one owned string and runs one async command.
            exact.check_budget(&format!("exact_{n}"), return_only, runs, 2 * n as u64 + 1);
            // The allowance is per request, independent of the number of rules.
            template.check_budget(&format!("template_{n}"), exact, runs, 1);
        }
    }
}
