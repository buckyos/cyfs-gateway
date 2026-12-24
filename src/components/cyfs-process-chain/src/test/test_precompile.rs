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
