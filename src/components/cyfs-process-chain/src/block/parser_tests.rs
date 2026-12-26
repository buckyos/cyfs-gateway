use super::*;
use crate::collection::{CollectionValue, NumberValue};

#[test]
fn parse_zero_argument_substitution() {
    let (tail, arg) = BlockParser::parse_command_subst("$(serial) next").unwrap();
    assert_eq!(tail, " next");
    assert!(matches!(arg, CommandArg::CommandSubstitution(_)));
    assert!(BlockParser::parse_command_subst("$()").is_err());
}

#[test]
fn test_parse_literal() {
    let (input, arg) = BlockParser::parse_literal("abc").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "abc");
    assert!(matches!(arg, CommandArg::Literal(_)));

    let (input, arg) = BlockParser::parse_literal("true").unwrap();
    assert_eq!(input, "");
    assert!(matches!(
        arg,
        CommandArg::TypedLiteral(_, CollectionValue::Bool(true))
    ));

    let (input, arg) = BlockParser::parse_literal("123").unwrap();
    assert_eq!(input, "");
    assert!(matches!(
        arg,
        CommandArg::TypedLiteral(_, CollectionValue::Number(NumberValue::Int(123)))
    ));

    let (input, arg) = BlockParser::parse_literal("12.5").unwrap();
    assert_eq!(input, "");
    assert!(matches!(
        arg,
        CommandArg::TypedLiteral(_, CollectionValue::Number(NumberValue::Float(v)))
        if (v - 12.5).abs() < f64::EPSILON
    ));

    let (input, arg) = BlockParser::parse_literal("null").unwrap();
    assert_eq!(input, "");
    assert!(matches!(
        arg,
        CommandArg::TypedLiteral(_, CollectionValue::Null)
    ));

    let (input, arg) = BlockParser::parse_literal("\"abc def\"").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "abc def");
    assert!(matches!(arg, CommandArg::StringLiteral(_)));

    let (input, arg) = BlockParser::parse_literal("\"line\\nbreak\"").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "line\nbreak");

    let (input, arg) = BlockParser::parse_literal("'abc def'").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "abc def");
    assert!(matches!(arg, CommandArg::StringLiteral(_)));

    let (input, arg) = BlockParser::parse_literal("test123_").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "test123_");

    // Test parse url tcp://127.0.0.1:8083
    let (input, arg) = BlockParser::parse_literal("tcp://127.0.0.1:8083").unwrap();
    assert_eq!(input, "");
    assert_eq!(arg.as_literal_str().unwrap(), "tcp://127.0.0.1:8083");
}

#[test]
fn test_parse_collection_literals() {
    let (input, arg) =
        BlockParser::parse_arg(r#"{"kind": "app", app_id: $REQ.appId, "tags": ["a", 2]}"#)
            .unwrap();
    assert_eq!(input, "");

    match arg {
        CommandArg::MapLiteral(entries) => {
            assert_eq!(entries.len(), 3);
            assert_eq!(entries[0].0, "kind");
            assert_eq!(entries[1].0, "app_id");
            assert_eq!(entries[2].0, "tags");

            assert!(matches!(entries[0].1, CommandArg::StringLiteral(_)));
            assert!(matches!(entries[1].1, CommandArg::Var(_)));

            match &entries[2].1 {
                CommandArg::ListLiteral(items) => {
                    assert_eq!(items.len(), 2);
                    assert!(matches!(items[0], CommandArg::StringLiteral(_)));
                    assert!(matches!(items[1], CommandArg::TypedLiteral(_, _)));
                }
                other => panic!("expected list literal, got {:?}", other),
            }
        }
        other => panic!("expected map literal, got {:?}", other),
    }

    let (input, arg) =
        BlockParser::parse_arg(r#"[{"node": $REQ.node}, ["raft", "inter"], null]"#).unwrap();
    assert_eq!(input, "");

    match arg {
        CommandArg::ListLiteral(items) => {
            assert_eq!(items.len(), 3);
            assert!(matches!(items[0], CommandArg::MapLiteral(_)));
            assert!(matches!(items[1], CommandArg::ListLiteral(_)));
            assert!(matches!(
                items[2],
                CommandArg::TypedLiteral(_, CollectionValue::Null)
            ));
        }
        other => panic!("expected list literal, got {:?}", other),
    }
}

#[test]
fn test_parse_multiline_collection_literal_block() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            local route={
                "kind": "app",
                "target": {
                    "node_id": $REQ.nodeId
                },
                "ports": [
                    3180,
                    3181
                ]
            };
            return --from lib $route.target.node_id;
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 2);

    let statement = &block.lines[0].statements[0];
    let assign = statement.expressions[0].1.as_command().unwrap();
    assert_eq!(assign.command.name, "assign");
    assert!(matches!(assign.command.args[2], CommandArg::MapLiteral(_)));
}

#[test]
fn test_parse_case_statement() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            case then
                when match-reg $REQ.host "^admin\\." then
                    return --from lib "admin";
                when strip-prefix $REQ.path "/api" then
                    return --from lib "api";
                else
                    return --from lib "default";
                end
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 1);

    let statement = &block.lines[0].statements[0];
    let case_statement = statement.case_statement.as_ref().unwrap();
    assert!(case_statement.subject.is_none());
    assert!(case_statement.binding_var.is_none());
    assert_eq!(case_statement.branches.len(), 2);
    assert!(case_statement.else_lines.is_some());
}

#[test]
fn test_parse_case_statement_with_subject_alias() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            case $REQ.path as path then
                when match $path "/api/*" then
                    return --from lib "api";
                end
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 1);

    let statement = &block.lines[0].statements[0];
    let case_statement = statement.case_statement.as_ref().unwrap();
    assert!(matches!(case_statement.subject, Some(CommandArg::Var(_))));
    assert_eq!(case_statement.binding_var.as_deref(), Some("path"));
    assert_eq!(case_statement.branches.len(), 1);
}

#[test]
fn test_parse_interpolated_unquoted() {
    let (rest, arg) = BlockParser::parse_arg("test1.($test1.key3)").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_command_substitution());
}

#[test]
fn test_parse_dynamic_var_dollar() {
    let (rest, arg) = BlockParser::parse_arg("$test1.($test1.key3)").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(arg.as_var_str(), Some("test1.($test1.key3)"));
}

#[test]
fn test_parse_dynamic_var_braced() {
    let (rest, arg) = BlockParser::parse_arg("${test1.($test1.key3)}").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(arg.as_var_str(), Some("test1.($test1.key3)"));
}

#[test]
fn test_parse_bracket_var_dollar() {
    let (rest, arg) = BlockParser::parse_arg("$geoByIp[$REQ.clientIp].country").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(arg.as_var_str(), Some("geoByIp[$REQ.clientIp].country"));
}

#[test]
fn test_parse_bracket_var_braced_with_quotes() {
    let (rest, arg) = BlockParser::parse_arg("${geoByIp[\"1.2.3.4\"].country}").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(arg.as_var_str(), Some("geoByIp[\"1.2.3.4\"].country"));
}

#[test]
fn test_parse_braced_var_with_safe_access_and_default() {
    let (rest, arg) =
        BlockParser::parse_arg("${geoByIp[$REQ.clientIp]?.country ?? \"unknown\"}").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(
        arg.as_var_str(),
        Some("geoByIp[$REQ.clientIp]?.country ?? \"unknown\"")
    );
}

#[test]
fn test_parse_dollar_var_with_safe_access() {
    let (rest, arg) = BlockParser::parse_arg("$REQ.geo?.country").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(arg.as_var_str(), Some("REQ.geo?.country"));
}

#[test]
fn test_parse_dollar_var_with_safe_access_and_inline_default() {
    let (rest, arg) =
        BlockParser::parse_arg("$geoByIp[$REQ.clientIp]?.country??\"unknown\"").unwrap();
    assert_eq!(rest, "");
    assert!(arg.is_var());
    assert_eq!(
        arg.as_var_str(),
        Some("geoByIp[$REQ.clientIp]?.country??\"unknown\"")
    );
}

#[test]
fn test_parse() {
    let parser = BlockParser::new("test_block");

    let block_str = r#"
            (map_create test_map) (map_create test_map2);
        "#;
    let ret = parser.parse(block_str);
    assert!(ret.is_err());

    let block_str = r#"
            ! map_create test_map && !!map_create test_map2;
        "#;
    let ret = parser.parse(block_str);
    assert!(ret.is_ok());
    let block = ret.unwrap();
    let line = block.lines.first().unwrap();
    assert_eq!(line.statements.len(), 1);
    let statement = &line.statements[0];
    assert_eq!(statement.expressions.len(), 2);
    assert_eq!(statement.expressions[0].0, Some(Operator::Not));
    assert_eq!(
        statement.expressions[0]
            .1
            .as_command()
            .unwrap()
            .command
            .name,
        "map_create"
    );
    assert_eq!(statement.expressions[0].2, Some(Operator::And));
    assert_eq!(statement.expressions[1].0, None);
    assert_eq!(
        statement.expressions[1]
            .1
            .as_command()
            .unwrap()
            .command
            .name,
        "map_create"
    );
    assert_eq!(statement.expressions[1].2, None);

    let block_str = r#"
            (map_create test_map) && (map_create test_map2 || map_create test_map3);
            local key1="test.key1";
            map_create test_map && map_add test_map key1 value1 && map_add test_map key2 $(append ${key1} _value2);
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.id, "test_block");
    assert_eq!(block.lines.len(), 3);

    // Test string literal with escapes and substitution
    let block_str = r#"
            local VAR = "test_string1";
            echo "a dollar sign: \$ and a variable: ${VAR}";
            echo "This is a test string with a newline\nand a tab\tand a quote\" and a dollar sign \$ and a variable ${VAR}";
            echo 'This is another test string with single quotes';
            echo "This is a test with an escaped quote: \" and a variable: ${VAR}";
        "#;
    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.id, "test_block");
    assert_eq!(block.lines.len(), 5);
}

#[test]
fn test_parse_for_statement_single_var() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            for item in $items then
                echo $item;
            end
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 1);
    let statement = &block.lines[0].statements[0];
    assert!(statement.for_statement.is_some());
    let for_statement = statement.for_statement.as_ref().unwrap();
    assert_eq!(for_statement.key_var, "item");
    assert!(for_statement.value_var.is_none());
    assert_eq!(for_statement.lines.len(), 1);
}

#[test]
fn test_parse_for_statement_key_value() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            for key, value in $routes then
                echo $key $value;
            end
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 1);
    let statement = &block.lines[0].statements[0];
    let for_statement = statement.for_statement.as_ref().unwrap();
    assert_eq!(for_statement.key_var, "key");
    assert_eq!(for_statement.value_var.as_deref(), Some("value"));
    assert_eq!(for_statement.lines.len(), 1);
}

#[test]
fn test_parse_for_statement_missing_end() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            for item in $items then
                echo $item;
        "#;

    let err = parser.parse(block_str).unwrap_err();
    assert!(
        err.contains("Missing 'end' for for statement"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn test_parse_match_result_statement() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            match-result $(invoke --chain auth_flow)
            ok(value)
                echo $value;
            err(err_value)
                echo $err_value;
            control(action, from, control_value)
                echo $action $from $control_value;
            end
        "#;

    let block = parser.parse(block_str).unwrap();
    assert_eq!(block.lines.len(), 1);

    let statement = &block.lines[0].statements[0];
    let match_result = statement.match_result_statement.as_ref().unwrap();
    assert!(match_result.command.as_command().is_some());
    assert_eq!(
        match_result.ok_branch.as_ref().unwrap().binding_var,
        "value"
    );
    assert_eq!(
        match_result.err_branch.as_ref().unwrap().binding_var,
        "err_value"
    );

    let control_branch = match_result.control_branch.as_ref().unwrap();
    assert_eq!(control_branch.action_var, "action");
    assert_eq!(control_branch.from_var, "from");
    assert_eq!(control_branch.value_var, "control_value");
}

#[test]
fn test_parse_match_result_requires_command_substitution() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            match-result invoke --chain auth_flow
            ok(value)
                echo $value;
            end
        "#;

    let err = parser.parse(block_str).unwrap_err();
    assert!(
        err.contains("requires command substitution syntax '$(...)'"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn test_parse_match_result_duplicate_branch() {
    let parser = BlockParser::new("test_block");
    let block_str = r#"
            match-result $(invoke --chain auth_flow)
            ok(value)
                echo $value;
            ok(other)
                echo $other;
            end
        "#;

    let err = parser.parse(block_str).unwrap_err();
    assert!(
        err.contains("Duplicate 'ok' branch in match-result"),
        "unexpected error: {}",
        err
    );
}

#[test]
fn test_parse_comparison_sugar_loose() {
    let (rest, expr) = BlockParser::parse_expression("$a == \"1\"").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "eq");
    assert_eq!(cmd.command.args.len(), 4);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("eq"));
    assert_eq!(cmd.command.args[1].as_literal_str(), Some("--loose"));
    assert!(matches!(cmd.command.args[2], CommandArg::Var(_)));
    assert!(matches!(cmd.command.args[3], CommandArg::StringLiteral(_)));
}

#[test]
fn test_parse_var_path_assignment_sugar() {
    let (rest, expr) = BlockParser::parse_expression("${REQ.host} = www.buckyos.com").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "assign");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("chain"));
    assert_eq!(cmd.command.args[1].as_literal_str(), Some("REQ.host"));
    assert_eq!(
        cmd.command.args[2].as_literal_str(),
        Some("www.buckyos.com")
    );
}

#[test]
fn test_parse_comparison_sugar_strict() {
    let (rest, expr) = BlockParser::parse_expression("$a === \"1\"").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "eq");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("eq"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(cmd.command.args[2], CommandArg::StringLiteral(_)));
}

#[test]
fn test_parse_comparison_sugar_ne_loose() {
    let (rest, expr) = BlockParser::parse_expression("$a != \"1\"").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "ne");
    assert_eq!(cmd.command.args.len(), 4);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("ne"));
    assert_eq!(cmd.command.args[1].as_literal_str(), Some("--loose"));
    assert!(matches!(cmd.command.args[2], CommandArg::Var(_)));
    assert!(matches!(cmd.command.args[3], CommandArg::StringLiteral(_)));
}

#[test]
fn test_parse_comparison_sugar_ne_strict() {
    let (rest, expr) = BlockParser::parse_expression("$a !== \"1\"").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "ne");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("ne"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(cmd.command.args[2], CommandArg::StringLiteral(_)));
}

#[test]
fn test_parse_comparison_sugar_gt() {
    let (rest, expr) = BlockParser::parse_expression("$a > 1").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "gt");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("gt"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(
        cmd.command.args[2],
        CommandArg::TypedLiteral(_, _)
    ));
}

#[test]
fn test_parse_comparison_sugar_ge() {
    let (rest, expr) = BlockParser::parse_expression("$a >= 1").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "ge");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("ge"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(
        cmd.command.args[2],
        CommandArg::TypedLiteral(_, _)
    ));
}

#[test]
fn test_parse_comparison_sugar_lt() {
    let (rest, expr) = BlockParser::parse_expression("$a < 1").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "lt");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("lt"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(
        cmd.command.args[2],
        CommandArg::TypedLiteral(_, _)
    ));
}

#[test]
fn test_parse_comparison_sugar_le() {
    let (rest, expr) = BlockParser::parse_expression("$a <= 1").unwrap();
    assert_eq!(rest, "");

    let cmd = expr.as_command().unwrap();
    assert_eq!(cmd.command.name, "le");
    assert_eq!(cmd.command.args.len(), 3);
    assert_eq!(cmd.command.args[0].as_literal_str(), Some("le"));
    assert!(matches!(cmd.command.args[1], CommandArg::Var(_)));
    assert!(matches!(
        cmd.command.args[2],
        CommandArg::TypedLiteral(_, _)
    ));
}
