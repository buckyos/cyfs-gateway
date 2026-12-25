mod common;

use common::{
    CAPTURE_STATUS_VALUE_CASE, CASE_WHEN_PIPELINE_CASE, EMPTY_RETURN_CASE, FIRST_OK_ALL_FAIL_CASE,
    FIRST_OK_FIRST_SUCCESS_CASE, FIRST_OK_LAST_SUCCESS_CASE, FIRST_OK_SUCCESS_CASE,
    HOST_CLASSIFY_PIPELINE_CASE, IF_ELIF_PIPELINE_CASE, INVOKE_HELPER_RETURN_CASE,
    JS_EXECUTE_BOOL_CASE, JS_EXECUTE_MAP_RESULT_CASE, JS_EXECUTE_SET_RESULT_CASE,
    JS_REGISTER_BOOL_CASE, LIST_PATH_READ_CASE, LITERAL_AND_ACCESS_CASE,
    MAP_REDUCE_EXTERNAL_VARS_CASE, MATCH_CAPTURE_PIPELINE_CASE, MATCH_RESULT_FLOW_CASE,
    PHASE2_SCALES, PHASE2_SMALL_SCALE, ROUTE_PREFIX_PIPELINE_CASE, SCALE_SMALL,
    URI_QUERY_PIPELINE_CASE, VAR_READ_FLAT_CASE, VAR_READ_PATH_CASE, black_box_result,
    build_bench_data_dir, build_capture_status_value_linked_fixture,
    build_case_when_pipeline_linked_fixture, build_empty_return_link_fixture,
    build_empty_return_linked_fixture, build_first_ok_all_fail_linked_fixture,
    build_first_ok_first_success_linked_fixture, build_first_ok_last_success_linked_fixture,
    build_first_ok_success_linked_fixture, build_host_classify_pipeline_linked_fixture,
    build_if_elif_pipeline_linked_fixture, build_invoke_helper_return_linked_fixture,
    build_js_execute_bool_linked_fixture, build_js_execute_map_result_linked_fixture,
    build_js_execute_set_result_linked_fixture, build_list_path_read_linked_fixture,
    build_literal_and_access_linked_fixture, build_map_reduce_external_vars_linked_fixture,
    build_match_capture_pipeline_linked_fixture, build_match_result_flow_linked_fixture,
    build_route_prefix_pipeline_linked_fixture, build_uri_query_pipeline_linked_fixture,
    build_var_read_flat_linked_fixture, build_var_read_path_linked_fixture, disable_logging,
    js_bool_command_source, load_empty_return_lib, prepare_exec,
};
use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, BenchmarkId, Criterion, criterion_group, criterion_main};
use cyfs_process_chain::{
    CoercionPolicy, ExecutionPolicy, HookPointEnv, MissingVarPolicy, ProcessChainLibExecutor,
};
use std::time::Duration;
use tokio::runtime::Runtime;

fn cold_group<'a>(c: &'a mut Criterion, name: &str) -> BenchmarkGroup<'a, WallTime> {
    let mut group = c.benchmark_group(name);
    group.sample_size(20);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(5));
    group
}

fn hot_group<'a>(c: &'a mut Criterion, name: &str) -> BenchmarkGroup<'a, WallTime> {
    let mut group = c.benchmark_group(name);
    group.sample_size(50);
    group.warm_up_time(Duration::from_secs(3));
    group.measurement_time(Duration::from_secs(8));
    group.noise_threshold(0.03);
    group
}

fn bench_fork_exec(
    group: &mut BenchmarkGroup<'_, WallTime>,
    rt: &Runtime,
    case: &str,
    scale: &str,
    exec: &ProcessChainLibExecutor,
    context: &str,
) {
    let result = rt.block_on(exec.fork().execute_lib()).expect(context);
    common::check_result(case, scale, result);
    group.bench_function(BenchmarkId::new(case, scale), |b| {
        b.to_async(rt).iter(|| async {
            let result = exec.fork().execute_lib().await.expect(context);
            black_box_result(result);
        });
    });
}

fn phase2_scope(case: &str, scale: &str) -> String {
    format!(
        "bench-phase2-{}-{}",
        case.replace('_', "-"),
        scale.to_ascii_lowercase()
    )
}

fn bench_parse_empty_return(c: &mut Criterion) {
    let mut group = cold_group(c, "phase1/parse_only");
    group.bench_function(BenchmarkId::new(EMPTY_RETURN_CASE, SCALE_SMALL), |b| {
        b.iter(|| {
            let lib = load_empty_return_lib().expect("parse empty_return benchmark fixture");
            criterion::black_box(lib.get_len().expect("parsed lib length"));
        });
    });
    group.finish();
}

fn bench_link_empty_return(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for link benchmark");
    let fixture = rt
        .block_on(build_empty_return_link_fixture("bench-link-empty-return"))
        .expect("build link fixture");

    let mut group = cold_group(c, "phase1/link_only");
    group.bench_function(BenchmarkId::new(EMPTY_RETURN_CASE, SCALE_SMALL), |b| {
        b.to_async(&rt).iter(|| async {
            let linked = fixture
                .hook_point_env
                .link_hook_point(&fixture.hook_point)
                .await
                .expect("link empty_return hook point");
            criterion::black_box(linked);
        });
    });
    group.finish();
}

fn bench_prepare_exec_empty_return(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for prepare_exec benchmark");
    let fixture = rt
        .block_on(build_empty_return_linked_fixture(
            "bench-prepare-exec-empty-return",
        ))
        .expect("build linked fixture");

    let mut group = cold_group(c, "phase1/prepare_exec_only");
    group.bench_function(BenchmarkId::new(EMPTY_RETURN_CASE, SCALE_SMALL), |b| {
        b.to_async(&rt).iter(|| async {
            let exec = fixture
                .linked
                .prepare_exec_lib(common::EMPTY_RETURN_LIB_ID)
                .expect("prepare empty_return exec");
            criterion::black_box(exec);
        });
    });
    group.finish();
}

fn bench_execute_empty_return_api(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for execute_api benchmark");
    let fixture = rt
        .block_on(build_empty_return_linked_fixture(
            "bench-execute-api-empty-return",
        ))
        .expect("build linked fixture");

    let result = rt
        .block_on(fixture.linked.execute_lib(common::EMPTY_RETURN_LIB_ID))
        .expect("check empty_return via public api");
    common::check_result(EMPTY_RETURN_CASE, SCALE_SMALL, result);

    let mut group = hot_group(c, "phase1/execute_api_hot");
    group.bench_function(BenchmarkId::new(EMPTY_RETURN_CASE, SCALE_SMALL), |b| {
        b.to_async(&rt).iter(|| async {
            let result = fixture
                .linked
                .execute_lib(common::EMPTY_RETURN_LIB_ID)
                .await
                .expect("execute empty_return via public api");
            black_box_result(result);
        });
    });
    group.finish();
}

fn bench_execute_empty_return_fork(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for execute_fork benchmark");
    let empty_fixture = rt
        .block_on(build_empty_return_linked_fixture(
            "bench-execute-fork-empty-return",
        ))
        .expect("build linked fixture");
    let empty_exec = prepare_exec(&empty_fixture).expect("prepare empty_return exec");
    let flat_fixture = rt
        .block_on(build_var_read_flat_linked_fixture(
            "bench-execute-fork-var-read-flat",
        ))
        .expect("build var_read_flat fixture");
    let flat_exec = prepare_exec(&flat_fixture).expect("prepare var_read_flat exec");
    let path_fixture = rt
        .block_on(build_var_read_path_linked_fixture(
            "bench-execute-fork-var-read-path",
        ))
        .expect("build var_read_path fixture");
    let path_exec = prepare_exec(&path_fixture).expect("prepare var_read_path exec");
    let list_fixture = rt
        .block_on(build_list_path_read_linked_fixture(
            "bench-execute-fork-list-path-read",
        ))
        .expect("build list_path_read fixture");
    let list_exec = prepare_exec(&list_fixture).expect("prepare list_path_read exec");

    let mut group = hot_group(c, "phase1/execute_fork_hot");
    bench_fork_exec(
        &mut group,
        &rt,
        EMPTY_RETURN_CASE,
        SCALE_SMALL,
        &empty_exec,
        "execute empty_return via forked executor",
    );
    bench_fork_exec(
        &mut group,
        &rt,
        VAR_READ_FLAT_CASE,
        SCALE_SMALL,
        &flat_exec,
        "execute var_read_flat via forked executor",
    );
    bench_fork_exec(
        &mut group,
        &rt,
        VAR_READ_PATH_CASE,
        SCALE_SMALL,
        &path_exec,
        "execute var_read_path via forked executor",
    );
    bench_fork_exec(
        &mut group,
        &rt,
        LIST_PATH_READ_CASE,
        SCALE_SMALL,
        &list_exec,
        "execute list_path_read via forked executor",
    );
    group.finish();
}

fn bench_execute_phase2_pipelines(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for phase2 execute_fork benchmark");

    let mut group = hot_group(c, "phase2/execute_fork_hot");

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(ROUTE_PREFIX_PIPELINE_CASE, scale.label);
        let fixture = rt
            .block_on(build_route_prefix_pipeline_linked_fixture(&scope, scale))
            .expect("build route_prefix_pipeline fixture");
        let exec = prepare_exec(&fixture).expect("prepare route_prefix exec");
        bench_fork_exec(
            &mut group,
            &rt,
            ROUTE_PREFIX_PIPELINE_CASE,
            scale.label,
            &exec,
            "execute route_prefix_pipeline via forked executor",
        );
    }

    let host_classify_scope = phase2_scope(HOST_CLASSIFY_PIPELINE_CASE, SCALE_SMALL);
    let host_classify_fixture = rt
        .block_on(build_host_classify_pipeline_linked_fixture(
            &host_classify_scope,
        ))
        .expect("build host_classify_pipeline fixture");
    let host_classify_exec =
        prepare_exec(&host_classify_fixture).expect("prepare host_classify exec");
    bench_fork_exec(
        &mut group,
        &rt,
        HOST_CLASSIFY_PIPELINE_CASE,
        SCALE_SMALL,
        &host_classify_exec,
        "execute host_classify_pipeline via forked executor",
    );

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(URI_QUERY_PIPELINE_CASE, scale.label);
        let fixture = rt
            .block_on(build_uri_query_pipeline_linked_fixture(&scope, scale))
            .expect("build uri_query_pipeline fixture");
        let exec = prepare_exec(&fixture).expect("prepare uri_query exec");
        bench_fork_exec(
            &mut group,
            &rt,
            URI_QUERY_PIPELINE_CASE,
            scale.label,
            &exec,
            "execute uri_query_pipeline via forked executor",
        );
    }

    let match_capture_scope = phase2_scope(MATCH_CAPTURE_PIPELINE_CASE, SCALE_SMALL);
    let match_capture_fixture = rt
        .block_on(build_match_capture_pipeline_linked_fixture(
            &match_capture_scope,
            PHASE2_SMALL_SCALE,
        ))
        .expect("build match_capture_pipeline fixture");
    let match_capture_exec =
        prepare_exec(&match_capture_fixture).expect("prepare match_capture exec");
    bench_fork_exec(
        &mut group,
        &rt,
        MATCH_CAPTURE_PIPELINE_CASE,
        SCALE_SMALL,
        &match_capture_exec,
        "execute match_capture_pipeline via forked executor",
    );

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(FIRST_OK_FIRST_SUCCESS_CASE, scale.label);
        let fixture = rt
            .block_on(build_first_ok_first_success_linked_fixture(&scope, scale))
            .expect("build first_ok_first_success fixture");
        let exec = prepare_exec(&fixture).expect("prepare first_ok_first_success exec");
        bench_fork_exec(
            &mut group,
            &rt,
            FIRST_OK_FIRST_SUCCESS_CASE,
            scale.label,
            &exec,
            "execute first_ok_first_success via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(FIRST_OK_SUCCESS_CASE, scale.label);
        let fixture = rt
            .block_on(build_first_ok_success_linked_fixture(&scope, scale))
            .expect("build first_ok_success fixture");
        let exec = prepare_exec(&fixture).expect("prepare first_ok_success exec");
        bench_fork_exec(
            &mut group,
            &rt,
            FIRST_OK_SUCCESS_CASE,
            scale.label,
            &exec,
            "execute first_ok_success via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(FIRST_OK_LAST_SUCCESS_CASE, scale.label);
        let fixture = rt
            .block_on(build_first_ok_last_success_linked_fixture(&scope, scale))
            .expect("build first_ok_last_success fixture");
        let exec = prepare_exec(&fixture).expect("prepare first_ok_last_success exec");
        bench_fork_exec(
            &mut group,
            &rt,
            FIRST_OK_LAST_SUCCESS_CASE,
            scale.label,
            &exec,
            "execute first_ok_last_success via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(FIRST_OK_ALL_FAIL_CASE, scale.label);
        let fixture = rt
            .block_on(build_first_ok_all_fail_linked_fixture(&scope, scale))
            .expect("build first_ok_all_fail fixture");
        let exec = prepare_exec(&fixture).expect("prepare first_ok_all_fail exec");
        bench_fork_exec(
            &mut group,
            &rt,
            FIRST_OK_ALL_FAIL_CASE,
            scale.label,
            &exec,
            "execute first_ok_all_fail via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(CASE_WHEN_PIPELINE_CASE, scale.label);
        let fixture = rt
            .block_on(build_case_when_pipeline_linked_fixture(&scope, scale))
            .expect("build case_when_pipeline fixture");
        let exec = prepare_exec(&fixture).expect("prepare case_when exec");
        bench_fork_exec(
            &mut group,
            &rt,
            CASE_WHEN_PIPELINE_CASE,
            scale.label,
            &exec,
            "execute case_when_pipeline via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(IF_ELIF_PIPELINE_CASE, scale.label);
        let fixture = rt
            .block_on(build_if_elif_pipeline_linked_fixture(&scope, scale))
            .expect("build if_elif_pipeline fixture");
        let exec = prepare_exec(&fixture).expect("prepare if_elif exec");
        bench_fork_exec(
            &mut group,
            &rt,
            IF_ELIF_PIPELINE_CASE,
            scale.label,
            &exec,
            "execute if_elif_pipeline via forked executor",
        );
    }

    let match_result_scope = phase2_scope(MATCH_RESULT_FLOW_CASE, SCALE_SMALL);
    let match_result_fixture = rt
        .block_on(build_match_result_flow_linked_fixture(&match_result_scope))
        .expect("build match_result_flow fixture");
    let match_result_exec =
        prepare_exec(&match_result_fixture).expect("prepare match_result_flow exec");
    bench_fork_exec(
        &mut group,
        &rt,
        MATCH_RESULT_FLOW_CASE,
        SCALE_SMALL,
        &match_result_exec,
        "execute match_result_flow via forked executor",
    );

    group.finish();
}

fn bench_execute_phase3_structured_values(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for phase3 structured value benchmark");

    let mut group = hot_group(c, "phase3/execute_fork_hot");

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(LITERAL_AND_ACCESS_CASE, scale.label);
        let fixture = rt
            .block_on(build_literal_and_access_linked_fixture(&scope, scale))
            .expect("build literal_and_access fixture");
        let exec = prepare_exec(&fixture).expect("prepare literal_and_access exec");
        bench_fork_exec(
            &mut group,
            &rt,
            LITERAL_AND_ACCESS_CASE,
            scale.label,
            &exec,
            "execute literal_and_access via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(INVOKE_HELPER_RETURN_CASE, scale.label);
        let fixture = rt
            .block_on(build_invoke_helper_return_linked_fixture(&scope, scale))
            .expect("build invoke_helper_return fixture");
        let exec = prepare_exec(&fixture).expect("prepare invoke_helper_return exec");
        bench_fork_exec(
            &mut group,
            &rt,
            INVOKE_HELPER_RETURN_CASE,
            scale.label,
            &exec,
            "execute invoke_helper_return via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(CAPTURE_STATUS_VALUE_CASE, scale.label);
        let fixture = rt
            .block_on(build_capture_status_value_linked_fixture(&scope, scale))
            .expect("build capture_status_value fixture");
        let exec = prepare_exec(&fixture).expect("prepare capture_status_value exec");
        bench_fork_exec(
            &mut group,
            &rt,
            CAPTURE_STATUS_VALUE_CASE,
            scale.label,
            &exec,
            "execute capture_status_value via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(MAP_REDUCE_EXTERNAL_VARS_CASE, scale.label);
        let fixture = rt
            .block_on(build_map_reduce_external_vars_linked_fixture(&scope, scale))
            .expect("build map_reduce_external_vars fixture");
        let exec = prepare_exec(&fixture).expect("prepare map_reduce_external_vars exec");
        bench_fork_exec(
            &mut group,
            &rt,
            MAP_REDUCE_EXTERNAL_VARS_CASE,
            scale.label,
            &exec,
            "execute map_reduce_external_vars via forked executor",
        );
    }

    group.finish();
}

fn bench_js_register_only(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for phase3 js register benchmark");
    let data_dir =
        build_bench_data_dir("bench-phase3-js-register-bool").expect("create js register data dir");

    let mut group = cold_group(c, "phase3/js_register_only");
    group.bench_function(BenchmarkId::new(JS_REGISTER_BOOL_CASE, SCALE_SMALL), |b| {
        b.to_async(&rt).iter(|| {
            let data_dir = data_dir.clone();
            async move {
                let env = HookPointEnv::new("bench-phase3-js-register-bool", data_dir);
                env.register_js_external_command("check_host_bool", js_bool_command_source())
                    .await
                    .expect("register js bool command");
                criterion::black_box(env.get_external_command("check_host_bool").is_some());
            }
        });
    });
    group.finish();
}

fn bench_js_execute_phase3(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build tokio runtime for phase3 js execute benchmark");

    let bool_scope = phase2_scope(JS_EXECUTE_BOOL_CASE, SCALE_SMALL);
    let bool_fixture = rt
        .block_on(build_js_execute_bool_linked_fixture(&bool_scope))
        .expect("build js_execute_bool fixture");
    let bool_exec = prepare_exec(&bool_fixture).expect("prepare js_execute_bool exec");

    let mut group = hot_group(c, "phase3/js_execute_hot");
    bench_fork_exec(
        &mut group,
        &rt,
        JS_EXECUTE_BOOL_CASE,
        SCALE_SMALL,
        &bool_exec,
        "execute js_execute_bool via forked executor",
    );

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(JS_EXECUTE_MAP_RESULT_CASE, scale.label);
        let fixture = rt
            .block_on(build_js_execute_map_result_linked_fixture(&scope, scale))
            .expect("build js_execute_map_result fixture");
        let exec = prepare_exec(&fixture).expect("prepare js_execute_map_result exec");
        bench_fork_exec(
            &mut group,
            &rt,
            JS_EXECUTE_MAP_RESULT_CASE,
            scale.label,
            &exec,
            "execute js_execute_map_result via forked executor",
        );
    }

    for scale in PHASE2_SCALES {
        let scope = phase2_scope(JS_EXECUTE_SET_RESULT_CASE, scale.label);
        let fixture = rt
            .block_on(build_js_execute_set_result_linked_fixture(&scope, scale))
            .expect("build js_execute_set_result fixture");
        let exec = prepare_exec(&fixture).expect("prepare js_execute_set_result exec");
        bench_fork_exec(
            &mut group,
            &rt,
            JS_EXECUTE_SET_RESULT_CASE,
            scale.label,
            &exec,
            "execute js_execute_set_result via forked executor",
        );
    }

    group.finish();
}

// The same linked executor handles every sample. Inputs live in the parent
// environment so static/dynamic pairs differ only in the argument under test.
fn bench_command_arguments(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut group = c.benchmark_group("command_args");
    let helper = r#"<process_chain id="helper" priority="200">
        <block id="worker"><![CDATA[return --from chain "handled";]]></block>
    </process_chain>"#;
    let pipeline = r#"
        match-host $HOST "{service}-{env}.example.com" || return --from lib "miss";
        local path=$PATH;
        rewrite-path $path "/api/{node}/{plane}/**" "/v2/{plane}/{node}/**" || return --from lib "miss";
        return --from lib $(append $path "|" $(exec --chain helper));"#;
    let repeated = r#"match-path $PATH "/api/{node}/{plane}/**" || return --from lib "miss"; "#
        .repeat(8)
        + r#"return --from lib "hit";"#;
    let mut expr = String::from("$HOST");
    for _ in 0..8 {
        expr = format!(r#"$(append "x" {expr})"#);
    }
    let nested = format!("return --from lib {expr};");
    let many_lines = "eq 1 1;\n".repeat(8) + r#"return --from lib "hit";"#;
    for (case, script, expected) in [
        ("return_only", r#"return --from lib "hit";"#, "hit"),
        (
            "flat_read",
            r#"return --from lib $HOST;"#,
            "api-prod.Example.com",
        ),
        ("root_missing", "return --from lib $ABSENT;", ""),
        (
            "root_route",
            r#"match-host $HOST "{service}-{env}.example.com" || reject; match-path $PATH "/api/{node}/{plane}/**" || reject; return --from lib $HOST;"#,
            "api-prod.Example.com",
        ),
        (
            "path_read",
            r#"return --from lib $REQ.host;"#,
            "api-prod.Example.com",
        ),
        (
            "path_deep",
            "return --from lib $REQ.meta.host;",
            "api-prod.Example.com",
        ),
        ("path_missing", "return --from lib $REQ.meta.absent;", ""),
        ("path_index", "return --from lib $REQ.items.01;", "second"),
        (
            "path_subscript",
            "return --from lib $REQ[$FIELD];",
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
            "path_hit",
            r#"match-path $PATH "/api/{node}/{plane}/**" && return --from lib "hit";"#,
            "hit",
        ),
        (
            "path_miss",
            r#"match-path $PATH "/other/{node}/{plane}/**" || return --from lib "miss";"#,
            "miss",
        ),
        (
            "path_dynamic",
            r#"match-path $PATH $PATTERN && return --from lib "hit";"#,
            "hit",
        ),
        (
            "path_capture",
            r#"match-path --capture cap --capture-named named $PATH "/api/{node}/{plane}/**" && return --from lib $(append $cap[1] "|" $named.plane);"#,
            "node1|admin",
        ),
        (
            "host_hit",
            r#"match-host $HOST "{service}-{env}.example.com" && return --from lib "hit";"#,
            "hit",
        ),
        (
            "host_dynamic",
            r#"match-host $HOST $HOST_PATTERN && return --from lib "hit";"#,
            "hit",
        ),
        (
            "rewrite_path",
            r#"local path=$PATH; rewrite-path $path "/api/{node}/{plane}/**" "/v2/{plane}/{node}/**" && return --from lib $path;"#,
            "/v2/admin/node1/dir/file",
        ),
        (
            "rewrite_dynamic",
            r#"local path=$PATH; rewrite-path $path $PATTERN $OUTPUT && return --from lib $path;"#,
            "/v2/admin/node1/dir/file",
        ),
        (
            "rewrite_host",
            r#"local host=$HOST; rewrite-host $host "{service}-{env}.example.com" "{service}.{env}.internal" && return --from lib $host;"#,
            "api.prod.internal",
        ),
        (
            "exec",
            r#"return --from lib $(exec --chain helper);"#,
            "handled",
        ),
        (
            "exec_dynamic",
            r#"return --from lib $(exec --chain $CHAIN);"#,
            "handled",
        ),
        (
            "invoke",
            r#"return --from lib $(invoke --chain helper);"#,
            "handled",
        ),
        ("goto", r#"goto --chain helper --from lib;"#, "handled"),
        ("pipeline", pipeline, "/v2/admin/node1/dir/file|handled"),
        (
            "predicates",
            r#"starts-with $PATH "/api/" && ends-with $HOST ".com" && eq $HOST "api-prod.Example.com" && return --from lib "hit";"#,
            "hit",
        ),
        (
            "append",
            r#"return --from lib $(append "url:" $HOST ":" $PATH);"#,
            "url:api-prod.Example.com:/api/node1/admin/dir/file",
        ),
        (
            "literal_match",
            r#"match-path "/api/node1/admin/dir/file" "/api/{node}/{plane}/**" && return --from lib "hit";"#,
            "hit",
        ),
        (
            "named_only",
            r#"match-path --capture-named named $PATH "/api/{node}/{plane}/**" && return --from lib $named.plane;"#,
            "admin",
        ),
        (
            "positional_only",
            r#"match-path --capture cap $PATH "/api/{node}/{plane}/**" && return --from lib $cap[1];"#,
            "node1",
        ),
        (
            "regex_test",
            r#"match-reg "api-prod.Example.com" "^(?P<name>[a-z]+)-([a-z]+)" && return --from lib "hit";"#,
            "hit",
        ),
        ("eight_matches", repeated.as_str(), "hit"),
        (
            "replace_ignore_case",
            r#"local host=$HOST; replace -i $host ".example.com" ".internal" && return --from lib $host;"#,
            "api-prod.internal",
        ),
        (
            "replace_dynamic",
            r#"local host=$HOST; replace -i $host $SUFFIX ".internal" && return --from lib $host;"#,
            "api-prod.internal",
        ),
        (
            "replace_miss",
            r#"local host=$HOST; replace -i $host ".example.org" ".internal" || return --from lib $host;"#,
            "api-prod.Example.com",
        ),
    ] {
        let xml = common::build_root_xml("", script, helper);
        let fixture = rt
            .block_on(common::build_link_fixture(case, "routes", &xml))
            .unwrap();
        let env = &fixture.hook_point_env;
        for (key, value) in [
            ("PATH", "/api/node1/admin/dir/file"),
            ("PATTERN", "/api/{node}/{plane}/**"),
            ("OUTPUT", "/v2/{plane}/{node}/**"),
            ("HOST", "api-prod.Example.com"),
            ("HOST_PATTERN", "{service}-{env}.example.com"),
            ("CHAIN", "helper"),
            ("SUFFIX", ".example.com"),
        ] {
            rt.block_on(env.hook_point_env().create(
                key,
                cyfs_process_chain::CollectionValue::String(value.into()),
            ))
            .unwrap();
        }
        if matches!(
            case,
            "path_read"
                | "path_deep"
                | "path_missing"
                | "path_index"
                | "path_subscript"
                | "coalesce"
        ) {
            use cyfs_process_chain::{CollectionValue, MemoryListCollection, MemoryMapCollection};
            rt.block_on(async {
                let req = MemoryMapCollection::new_ref();
                let meta = MemoryMapCollection::new_ref();
                let items = MemoryListCollection::new_ref();
                let host = CollectionValue::String("api-prod.Example.com".into());
                meta.insert("host", host.clone()).await.unwrap();
                for name in ["first", "second"] {
                    items
                        .push(CollectionValue::String(name.into()))
                        .await
                        .unwrap();
                }
                req.insert("host", host).await.unwrap();
                req.insert("meta", CollectionValue::Map(meta))
                    .await
                    .unwrap();
                req.insert("items", CollectionValue::List(items))
                    .await
                    .unwrap();
                env.hook_point_env()
                    .create("FIELD", CollectionValue::String("host".into()))
                    .await
                    .unwrap();
                env.hook_point_env()
                    .create("REQ", CollectionValue::Map(req))
                    .await
                    .unwrap();
            });
        }
        let link = || async { env.link_hook_point(&fixture.hook_point).await.unwrap() };
        let linked = rt.block_on(link());
        let exec = linked.prepare_exec_lib(fixture.lib_id).unwrap();
        let result = rt.block_on(exec.fork().execute_lib()).unwrap();
        assert!(
            result
                .as_control()
                .is_some_and(|cmd| cmd.is_return_from_lib()),
            "{case}: {result:?}"
        );
        assert_eq!(result.value_ref().as_str(), Some(expected), "{case}");
        if case == "return_only" {
            // Isolate the cost of the scope and argument from command dispatch.
            let ctx = exec.context();
            let arg = cyfs_process_chain::CommandArg::Var("HOST".into());
            assert_eq!(
                rt.block_on(arg.evaluate_string(ctx)).unwrap(),
                "api-prod.Example.com"
            );
            let strict = exec.fork();
            let policy = ExecutionPolicy {
                missing_var: MissingVarPolicy::Strict,
                coercion: CoercionPolicy::Strict,
            };
            strict.context().env().set_policy(policy);
            assert_eq!(strict.fork().context().env().policy(), policy);
            group.bench_function("policy_read", |b| {
                b.iter(|| criterion::black_box(ctx.env()).policy())
            });
            group.bench_function("policy_unchanged", |b| {
                b.iter(|| {
                    strict
                        .context()
                        .env()
                        .set_policy(criterion::black_box(policy))
                })
            });
            group.bench_function("fork_strict", |b| {
                b.iter(|| criterion::black_box(strict.fork()))
            });
            group.bench_function("fork", |b| b.iter(|| criterion::black_box(exec.fork())));
            group.bench_function("fork_block", |b| {
                b.iter(|| criterion::black_box(ctx.fork_block()))
            });
            group.bench_function("fork_chain", |b| {
                b.iter(|| criterion::black_box(ctx.fork_chain()))
            });
            let keys: Vec<_> = (0..18).map(|i| format!("field{i}")).collect();
            for (count, reserved) in [(1, false), (11, false), (18, false), (11, true)] {
                let suffix = if reserved { "_reserved" } else { "" };
                group.bench_function(format!("env_create_{count}{suffix}"), |b| {
                    b.to_async(&rt).iter(|| async {
                        let env = cyfs_process_chain::Env::new(
                            cyfs_process_chain::EnvLevel::Global,
                            None,
                        );
                        if reserved {
                            env.init_local_with_capacity(count);
                        }
                        for key in &keys[..count] {
                            assert!(
                                env.create(key, cyfs_process_chain::CollectionValue::Null)
                                    .await
                                    .unwrap()
                            );
                        }
                        criterion::black_box(env)
                    })
                });
            }
            let duplicate =
                cyfs_process_chain::Env::new(cyfs_process_chain::EnvLevel::Global, None);
            assert!(
                rt.block_on(duplicate.create("held", cyfs_process_chain::CollectionValue::Null))
                    .unwrap()
            );
            group.bench_function("env_create_duplicate", |b| {
                b.to_async(&rt).iter(|| async {
                    assert!(
                        !duplicate
                            .create("held", cyfs_process_chain::CollectionValue::Null)
                            .await
                            .unwrap()
                    );
                })
            });
            group.bench_function("env_read", |b| {
                b.to_async(&rt).iter(|| async {
                    criterion::black_box(ctx.chain_env().get("HOST").await.unwrap().unwrap())
                })
            });
            group.bench_function("arg_read", |b| {
                b.to_async(&rt).iter(|| async {
                    criterion::black_box(arg.evaluate_string(ctx).await.unwrap())
                })
            });
        }
        if matches!(case, "pipeline" | "replace_ignore_case") {
            group.bench_function(format!("link_{case}"), |b| b.to_async(&rt).iter(link));
        }
        group.bench_function(case, |b| {
            b.to_async(&rt).iter(|| async {
                black_box_result(exec.fork().execute_lib().await.unwrap());
            });
        });
    }
    group.finish();
}

fn criterion_benchmark(c: &mut Criterion) {
    disable_logging();
    bench_parse_empty_return(c);
    bench_link_empty_return(c);
    bench_prepare_exec_empty_return(c);
    bench_execute_empty_return_api(c);
    bench_execute_empty_return_fork(c);
    bench_execute_phase2_pipelines(c);
    bench_execute_phase3_structured_values(c);
    bench_js_register_only(c);
    bench_js_execute_phase3(c);
    bench_command_arguments(c);
}

criterion_group!(process_chain_runtime, criterion_benchmark);
criterion_main!(process_chain_runtime);
