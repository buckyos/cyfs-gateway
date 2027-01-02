use crate::*;

// Link once, then vary only runtime values. A bad constant in a dead branch
// must not make the library fail to link.
async fn link(script: &str, policy: CoercionPolicy) -> ProcessChainLibExecutor {
    let hook = HookPoint::new("precompile");
    let xml = format!(
        r#"<root>
        <process_chain id="main" priority="1">
            <block id="entry"><![CDATA[{script}]]></block>
        </process_chain>
        <process_chain id="alpha" priority="2">
            <block id="worker"><![CDATA[return --from chain "A";]]></block>
        </process_chain>
        <process_chain id="beta" priority="3">
            <block id="worker"><![CDATA[return --from chain "B";]]></block>
        </process_chain>
    </root>"#
    );
    hook.load_process_chain_lib("routes", 0, &xml)
        .await
        .unwrap();
    let env = HookPointEnv::new("precompile", std::env::temp_dir());
    env.set_coercion_policy(policy);
    env.link_hook_point(&hook)
        .await
        .unwrap()
        .prepare_exec_lib("routes")
        .unwrap()
}

async fn run(
    exec: &ProcessChainLibExecutor,
    values: &[(&str, &str)],
) -> Result<CommandResult, String> {
    let fork = exec.fork();
    for (key, value) in values {
        fork.global_env()
            .create(key, CollectionValue::String((*value).to_owned()))
            .await?;
    }
    fork.execute_lib().await
}

#[tokio::test]
async fn template_errors_are_lazy_and_keep_the_first_failure() {
    for (command, message) in [
        (r#"match-path $p "/{x}/{x}";"#, "duplicate capture name 'x'"),
        (r#"match-host $p "**.com";"#, "before the last segment"),
        (r#"rewrite-path $p "/{x}" "/{bad";"#, "missing closing"),
        (
            r#"rewrite-path $p "/{x}" "/{unknown}/{bad";"#,
            "unknown capture name 'unknown'",
        ),
        (
            r#"rewrite-path $p "/{x}" "**/{bad";"#,
            "does not capture remaining segments",
        ),
        (r#"rewrite-host $p "{x}" "{9}";"#, "capture name '9'"),
    ] {
        let script = format!(r#"eq $p "skip" && return --from lib "skip"; {command}"#);
        let exec = link(&script, CoercionPolicy::Strict).await;
        assert_eq!(run(&exec, &[("p", "skip")]).await.unwrap().value(), "skip");
        let err = run(&exec, &[("p", "/x")]).await.unwrap_err();
        assert!(err.contains(message), "{command}: {err}");
    }
}

#[tokio::test]
async fn rewrite_skips_invalid_replacement_on_miss_but_evaluates_dynamic_arguments() {
    let script = r#"rewrite-path $p "/hit/{id}" "/{bad" || return --from lib $p;"#;
    let exec = link(script, CoercionPolicy::Strict).await;
    assert_eq!(
        run(&exec, &[("p", "/miss/x")]).await.unwrap().value(),
        "/miss/x"
    );
    assert!(
        run(&exec, &[("p", "/hit/x")])
            .await
            .unwrap_err()
            .contains("missing closing")
    );

    // Argument evaluation precedes matching even when the static pattern is invalid.
    for pattern in ["/miss", "/{bad"] {
        let script =
            format!(r#"local replacement=true; rewrite-path $p "{pattern}" $replacement;"#);
        let exec = link(&script, CoercionPolicy::Strict).await;
        let err = run(&exec, &[("p", "/hit")]).await.unwrap_err();
        assert!(err.contains("found Bool (strict coercion)"), "{err}");
    }
}

#[tokio::test]
async fn static_and_dynamic_template_parts_are_independent_across_forks() {
    let script = r#"
        match-host --capture cap --capture-named named $host "{name}-{stage}.EXAMPLE" || return --from lib "host_miss";
        rewrite-path $p $pattern "/new/{id}/**/**" || return --from lib "pattern_miss";
        rewrite-path $p "/new/{id}/**" $replacement || return --from lib "output_miss";
        return --from lib $(append $cap[1] "|" $named.stage "|" $p);
    "#;
    let exec = link(script, CoercionPolicy::Strict).await;
    for (host, input, pattern, replacement, expected) in [
        (
            "北-京-dev.example",
            "/a/x/dir/",
            "/a/{id}/**",
            "/{id}/**",
            "北-京|dev|/x/dir//dir/",
        ),
        (
            "api-prod.EXAMPLE",
            "/b/y",
            "/b/{id}/**",
            "/v2/{id}/{id}/**",
            "api|prod|/v2/y/y",
        ),
        (
            "api-prod.EXAMPLE",
            "/a/x",
            "/b/{id}/**",
            "/v2/{id}",
            "pattern_miss",
        ),
    ] {
        let result = run(
            &exec,
            &[
                ("host", host),
                ("p", input),
                ("pattern", pattern),
                ("replacement", replacement),
            ],
        )
        .await
        .unwrap();
        assert_eq!(result.value(), expected);
    }
}

#[tokio::test]
async fn typed_literals_still_obey_strict_coercion() {
    for script in [
        r#"match-path "true" true;"#,
        r#"rewrite-host $p "true" true;"#,
        "exec --chain true;",
        "invoke --chain true;",
        "goto --chain true --from lib;",
    ] {
        let exec = link(script, CoercionPolicy::Strict).await;
        let err = run(&exec, &[("p", "true")]).await.unwrap_err();
        assert!(
            err.contains("Expected string value, found Bool (strict coercion)"),
            "{script}: {err}"
        );
    }
}

#[tokio::test]
async fn target_parsing_preserves_lazy_errors_and_scope() {
    for (script, message) in [
        ("exec --chain a:b:c;", "Failed to parse exec target 'a:b:c'"),
        (
            "invoke --block a:b:c:d --arg key $missing;",
            "Failed to parse invoke target 'a:b:c:d'",
        ),
        (
            "goto --lib a:b --from lib;",
            "Failed to parse invoke target 'a:b'",
        ),
        (
            "exec --chain absent;",
            "Process chain with id 'absent' not found",
        ),
    ] {
        let script = format!(r#"eq $site "skip" && return --from lib "skip"; {script}"#);
        let exec = link(&script, CoercionPolicy::Strict).await;
        assert_eq!(
            run(&exec, &[("site", "skip")]).await.unwrap().value(),
            "skip"
        );
        let err = run(&exec, &[("site", "run")]).await.unwrap_err();
        assert!(err.contains(message), "{script}: {err}");
    }
}

#[tokio::test]
async fn dynamic_call_targets_are_resolved_per_fork() {
    for script in [
        "return --from lib $(exec --chain $target);",
        "return --from lib $(invoke --chain $target);",
        "goto --chain $target --from lib;",
    ] {
        let exec = link(script, CoercionPolicy::Strict).await;
        for (id, expected) in [("alpha", "A"), ("routes:beta", "B"), ("routes:alpha", "A")] {
            let result = run(&exec, &[("target", id)]).await.unwrap();
            assert!(result.as_control().unwrap().is_return_from_lib());
            assert_eq!(result.value(), expected, "{script}: {id}");
        }
    }
}

#[tokio::test]
async fn replace_ignore_case_escapes_literals_and_observes_dynamic_inputs() {
    let exec = link(
        r#"
        replace -i $p "a.b[0]" $replacement || return --from lib "miss";
        return --from lib $p;
    "#,
        CoercionPolicy::Strict,
    )
    .await;
    for (p, replacement, expected) in [
        ("A.B[0]|a.b[0]", "ok", "ok|ok"),
        ("A.B[0]|axB[0]", "新", "新|axB[0]"),
        ("axb0", "skip", "miss"),
    ] {
        let result = run(&exec, &[("p", p), ("replacement", replacement)])
            .await
            .unwrap();
        assert_eq!(result.value(), expected);
    }
    let exec = link(
        r#"
        replace --ignore-case $p $needle "X" || return --from lib $p;
        return --from lib $p;
    "#,
        CoercionPolicy::Strict,
    )
    .await;
    for (needle, expected) in [("É", "X.a"), (".", "éXa"), ("no", "é.a")] {
        let result = run(&exec, &[("p", "é.a"), ("needle", needle)])
            .await
            .unwrap();
        assert_eq!(result.value(), expected);
    }
}

#[tokio::test]
async fn replace_keeps_case_sensitive_and_typed_arguments() {
    let exec = link(
        r#"replace $p "Ab" "X"; return --from lib $p;"#,
        CoercionPolicy::Strict,
    )
    .await;
    assert_eq!(run(&exec, &[("p", "ABAb")]).await.unwrap().value(), "ABX");
    let exec = link(r#"replace -i $p true "X";"#, CoercionPolicy::Strict).await;
    let err = run(&exec, &[("p", "true")]).await.unwrap_err();
    assert!(err.contains("found Bool (strict coercion)"), "{err}");
}

#[tokio::test]
async fn capture_modes_agree_on_unicode_greediness_and_empty_segments() {
    for (flags, value, expected) in [
        ("", r#""ok""#, "ok"),
        (
            "--capture c",
            r#"$(append $c[1] "|" $c[2] "|" $c[3])"#,
            "北-京|末|",
        ),
        (
            "--capture-named m",
            r#"$(append $m.x "|" $m.y "|" $m.id)"#,
            "北-京|末|",
        ),
        (
            "--capture c --capture-named m",
            r#"$(append $c[0] "|" $m.x "|" $c[2])"#,
            "/北-京-末//尾/|北-京|末",
        ),
    ] {
        let script = format!(
            r#"match-path {flags} $p "/{{x}}-{{y}}/{{id}}/**" || return --from lib "miss"; return --from lib {value};"#
        );
        let exec = link(&script, CoercionPolicy::Strict).await;
        for (p, out) in [
            ("/北-京-末//尾/", expected),
            ("/北-京-末", "miss"),
            ("/北//尾/", "miss"),
        ] {
            assert_eq!(
                run(&exec, &[("p", p)]).await.unwrap().value(),
                out,
                "{flags}: {p}"
            );
        }
    }
}

#[tokio::test]
async fn rewrite_retains_empty_segments_and_repeated_rest_in_any_position() {
    let script = r#"rewrite-path $p "/{x}/**" "**/{x}/**/" || return --from lib "miss"; return --from lib $p;"#;
    let exec = link(script, CoercionPolicy::Strict).await;
    for (p, out) in [
        ("/中", "中/"),
        ("/中/", "/中//"),
        ("/中/a//b", "a//b/中/a//b/"),
        ("/", "/"),
    ] {
        assert_eq!(run(&exec, &[("p", p)]).await.unwrap().value(), out, "{p}");
    }
}

#[tokio::test]
async fn borrowed_predicates_and_append_keep_scalar_semantics() {
    let script = r#"
        eq "123" 123 && return --from lib "strict";
        eq --loose $number "123" || return --from lib "loose";
        eq --ignore-case "aBc" "ABC" || return --from lib "case";
        starts-with "中文/xyz" "中文/" || return --from lib "prefix";
        ends-with $suffix ".com" || return --from lib "suffix";
        match "abc.com" "*.com" || return --from lib "glob";
        match-reg "abc.com" "^([a-z]+)" || return --from lib "regex";
        match-reg "123" "^[a-z]" && return --from lib "unexpected";
        return --from lib $(append "头" $suffix ":" true "/" 12 "/" null "/" [1,2] "/" {k: "v"});
    "#;
    let script = format!("local number=123; {script}");
    let exec = link(&script, CoercionPolicy::Strict).await;
    for host in ["one.com", "two.com"] {
        assert_eq!(
            run(&exec, &[("suffix", host)]).await.unwrap().value(),
            format!("头{host}:[Bool]/[Number]/null/[List]/[Map]")
        );
    }
    let exec = link("starts-with true \"t\";", CoercionPolicy::Strict).await;
    assert!(
        run(&exec, &[])
            .await
            .unwrap_err()
            .contains("strict coercion")
    );
}

#[tokio::test]
async fn nested_append_and_capture_state_are_isolated_between_forks() {
    let mut expression = "$m.id".to_owned();
    for _ in 0..8 {
        expression = format!(r#"$(append "x" {expression})"#);
    }
    let script = format!(
        r#"match-path --capture-named m $p "/{{id}}" || return --from lib "miss"; return --from lib {expression};"#
    );
    let exec = link(&script, CoercionPolicy::Strict).await;
    let mut tasks = tokio::task::JoinSet::new();
    for i in 0..32 {
        let fork = exec.fork();
        tasks.spawn(async move {
            fork.global_env()
                .create("p", CollectionValue::String(format!("/{i}")))
                .await
                .unwrap();
            let result = fork.execute_lib().await.unwrap();
            assert_eq!(result.value(), format!("xxxxxxxx{i}"));
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
}

#[tokio::test]
async fn literal_append_and_comparison_keep_lazy_candidates() {
    let script = r#"
        ne "1" 1 || return --from lib "type";
        ne --loose "1" 1 && return --from lib "loose";
        oneof $v "hit" $(strlen true) || return --from lib "miss";
        return --from lib $(append "" "中" "文" "/tail");
    "#;
    let exec = link(script, CoercionPolicy::Strict).await;
    // The second candidate fails in strict mode only when reached.
    assert_eq!(
        run(&exec, &[("v", "hit")]).await.unwrap().value(),
        "中文/tail"
    );
    let err = run(&exec, &[("v", "other")]).await.unwrap_err();
    assert!(err.contains("strict coercion"), "{err}");
}

#[tokio::test]
async fn nested_if_and_groups_preserve_short_circuit_and_return() {
    let mut body = r#"return --from lib $(append "ok:" $name);"#.to_string();
    for _ in 0..12 {
        body = format!(
            "if !(eq $name \"skip\") then\n{body}\nelse\nreturn --from lib \"skipped\";\nend"
        );
    }
    let exec = link(&body, CoercionPolicy::Strict).await;
    for (name, expected) in [("one", "ok:one"), ("skip", "skipped"), ("two", "ok:two")] {
        let result = run(&exec, &[("name", name)]).await.unwrap();
        assert!(result.as_control().unwrap().is_return_from_lib());
        assert_eq!(result.value(), expected);
    }
}

#[tokio::test]
async fn simple_roots_and_recursive_literals_keep_lazy_defaults() {
    let exec = link(r#"return --from lib "ok";"#, CoercionPolicy::Strict).await;
    let arg = CommandArg::MapLiteral(vec![(
        "items".into(),
        CommandArg::ListLiteral(vec![
            CommandArg::Var("  route-name  ".into()),
            CommandArg::Var("route-name ?? $absent".into()),
            CommandArg::Var("missing ?? $route-name".into()),
        ]),
    )]);
    for name in ["one", "two"] {
        let fork = exec.fork();
        let context = fork.context();
        context
            .env()
            .set_missing_var_policy(MissingVarPolicy::Strict);
        context
            .env()
            .create(
                "route-name",
                CollectionValue::String(name.into()),
                EnvLevel::Block,
            )
            .await
            .unwrap();
        let result = arg.evaluate(context).await.unwrap();
        let items = result
            .as_map()
            .unwrap()
            .get("items")
            .await
            .unwrap()
            .unwrap();
        for index in 0..3 {
            let value = items.as_list().unwrap().get(index).await.unwrap().unwrap();
            assert_eq!(value.as_str(), Some(name));
        }
        let missing = CommandArg::Var("missing".into())
            .evaluate(context)
            .await
            .unwrap_err();
        assert_eq!(missing, "Variable 'missing' not found in context");
    }
}
