use super::helper::ComparisonOperand;
use super::template::{CaptureMode, TemplateArg, TemplateMatcher};
use super::types::*;
use crate::block::{CommandArg, CommandArgs};
use crate::chain::{Context, ParserContext};
use crate::collection::{CollectionValue, MemoryListCollection, MemoryMapCollection};
use clap::{Arg, ArgAction, ArgMatches, Command};
use globset::{GlobBuilder, GlobMatcher};
use regex::{Regex, RegexBuilder};
use std::sync::Arc;

// Match command use glob, like: match REQ_HEADER.host "*.local"

pub struct MatchCommandParser {
    cmd: Command,
}

impl MatchCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("match")
            .about("Match a value using glob pattern.")
            .after_help(
                r#"
Arguments:
  <value>     The string or variable to match.
  <pattern>   A glob pattern (e.g. *.domain.com, home.*.site.org)

Options:
  --no-ignore-case   Perform case-sensitive matching (default is case-insensitive)

Behavior:
  - Uses shell-style glob pattern matching.
  - Case-insensitive by default.
  - Pattern must follow shell glob syntax:
      *  — matches any number of characters
      ?  — matches a single character
      [...] — character class

Examples:
  match $REQ_HEADER.host "*.local"
  match username "admin*"
"#,
            )
            .arg(
                Arg::new("no_ignore_case")
                    .long("no-ignore-case")
                    .action(ArgAction::SetTrue)
                    .help("Perform case-sensitive matching (default is case-insensitive)"),
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The input string or variable to match"),
            )
            .arg(
                Arg::new("pattern")
                    .required(true)
                    .help("The glob pattern to match against"),
            );

        Self { cmd }
    }
}

impl CommandParser for MatchCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid match command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let value_index = matches.index_of("value").ok_or_else(|| {
            let msg = "Value argument is required for match command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value = args[value_index].clone();

        let pattern_index = matches.index_of("pattern").ok_or_else(|| {
            let msg = "Pattern argument is required for match command".to_string();
            error!("{}", msg);
            msg
        })?;

        let pattern_str = args[pattern_index].as_literal_str().ok_or_else(|| {
            let msg = format!(
                "Pattern argument must be a literal string: {:?}",
                args[pattern_index]
            );
            error!("{}", msg);
            msg
        })?;

        let no_ignore_case = matches.get_flag("no_ignore_case");
        let pattern = GlobBuilder::new(pattern_str)
            .case_insensitive(!no_ignore_case)
            .build()
            .map_err(|e| {
                let msg = format!("Invalid glob pattern: {}: {}", pattern_str, e);
                error!("{}", msg);
                msg
            })?
            .compile_matcher();

        let cmd = MatchCommandExecutor::new(value, pattern);
        Ok(Arc::new(Box::new(cmd)))
    }
}

// Match command executer
pub struct MatchCommandExecutor {
    pub value: CommandArg,
    pub pattern: GlobMatcher,
}

impl MatchCommandExecutor {
    pub fn new(value: CommandArg, pattern: GlobMatcher) -> Self {
        Self { value, pattern }
    }
}

#[async_trait::async_trait]
impl CommandExecutor for MatchCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        // First evaluate the value
        let value = self.value.evaluate_str(context).await?;

        if self.pattern.is_match(value.as_ref()) {
            Ok(CommandResult::success_with_value(CollectionValue::Bool(
                true,
            )))
        } else {
            Ok(CommandResult::error_with_value(CollectionValue::Bool(
                false,
            )))
        }
    }
}

// Match regex command, like: match-reg REQ_HEADER.host "^(.*)\.local$"
// If capture is provided, it stores match results in a fresh List accessible by `name[i]`
/*
 * match-reg some_input "^pattern$"
 * match-reg --capture name some_input "^pattern$"
 */

#[derive(Clone, Debug, Default)]
pub(crate) struct MatchCaptureTargets {
    positional: Option<String>,
    named: Option<String>,
}

fn parse_capture_target_name(
    matches: &ArgMatches,
    args: &CommandArgs,
    arg_name: &str,
) -> Result<Option<String>, String> {
    match matches.index_of(arg_name) {
        Some(index) => {
            let name = args[index].as_literal_str().ok_or_else(|| {
                let msg = format!("Capture name must be a literal string: {:?}", args[index]);
                error!("{}", msg);
                msg
            })?;
            Ok(Some(name.to_string()))
        }
        None => Ok(None),
    }
}

fn parse_capture_targets(
    matches: &ArgMatches,
    args: &CommandArgs,
) -> Result<MatchCaptureTargets, String> {
    let positional = parse_capture_target_name(matches, args, "capture")?;
    let named = parse_capture_target_name(matches, args, "capture_named")?;

    if positional.is_some() && positional == named {
        let msg = "capture and capture-named must use different variable names".to_string();
        error!("{}", msg);
        return Err(msg);
    }

    Ok(MatchCaptureTargets { positional, named })
}

pub struct MatchRegexCommandParser {
    cmd: Command,
}

impl MatchRegexCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("match-reg")
            .about("Match a value against a regular expression. Supports optional capture.")
            .after_help(
                r#"
Arguments:
  <value>      The string to match.
  <pattern>    The regular expression to match against.

Options:
  --capture name   Store regex match results into a fresh List variable accessible as name[0], name[1], ...
  --capture-named name   Store named regex captures into a fresh Map variable accessible as name.group
  --no-ignore-case   Perform case-sensitive matching (default is case-insensitive)

Behavior:
  - Uses Rust-style regular expressions.
  - If the pattern matches, the command returns success, otherwise it returns error.
  - If --capture is provided, match results are saved into a fresh List as:
      name[0] is the full matched text,
      name[1] is the first capture group,
      name[2] is the second capture group, etc.
  - If --capture-named is provided, named capture groups `(?P<name>...)` are saved into a fresh Map.
  - Unmatched optional named capture groups are stored as Null to preserve keys.
  - Unmatched optional capture groups are stored as Null to preserve indexes.
  - Default behavior is case-insensitive matching.

Examples:
  match-reg $REQ_HEADER.host "^(.*)\.local$"
  match-reg --capture parts $REQ_HEADER.host "^(.+)\.(local|dev)$"
  match-reg --capture-named host $REQ_HEADER.host "^(?P<app>.+)\.(?P<zone>local|dev)$"
"#,
            )
            .arg(
                Arg::new("no_ignore_case")
                    .long("no-ignore-case")
                    .action(ArgAction::SetTrue)
                    .help("Perform case-sensitive matching (default is case-insensitive)"),
            )
            .arg(
                Arg::new("capture")
                    .long("capture")
                    .value_name("name")
                    .help("Store regex match results into a fresh List variable"),
            )
            .arg(
                Arg::new("capture_named")
                    .long("capture-named")
                    .value_name("name")
                    .help("Store named regex captures into a fresh Map variable"),
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The input string or variable to match"),
            )
            .arg(
                Arg::new("pattern")
                    .required(true)
                    .help("The regular expression pattern"),
            );

        Self { cmd }
    }
}

impl CommandParser for MatchRegexCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid match-reg command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let capture_targets = parse_capture_targets(&matches, args)?;

        let value_index = matches.index_of("value").ok_or_else(|| {
            let msg = "Value argument is required for match-reg command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value = args[value_index].clone();

        let pattern_index = matches.index_of("pattern").ok_or_else(|| {
            let msg = "Pattern argument is required for match-reg command".to_string();
            error!("{}", msg);
            msg
        })?;
        let pattern_str = args[pattern_index].as_literal_str().ok_or_else(|| {
            let msg = format!(
                "Pattern argument must be a literal string: {:?}",
                args[pattern_index]
            );
            error!("{}", msg);
            msg
        })?;

        let no_ignore_case = matches.get_flag("no_ignore_case");
        let pattern = RegexBuilder::new(pattern_str)
            .case_insensitive(!no_ignore_case)
            .build()
            .map_err(|e| {
                let msg = format!("Invalid regex pattern: {}: {}", pattern_str, e);
                error!("{}", msg);
                msg
            })?;

        let cmd = MatchRegexCommandExecutor::new(value, pattern, capture_targets);

        Ok(Arc::new(Box::new(cmd)))
    }
}

// Match regex command executer
pub struct MatchRegexCommandExecutor {
    pub capture_targets: MatchCaptureTargets,
    pub value: CommandArg,
    pub pattern: Regex,
}

impl MatchRegexCommandExecutor {
    pub fn new(value: CommandArg, pattern: Regex, capture_targets: MatchCaptureTargets) -> Self {
        Self {
            value,
            pattern,
            capture_targets,
        }
    }

    async fn build_capture_list(caps: &regex::Captures<'_>) -> Result<CollectionValue, String> {
        let list = MemoryListCollection::new_ref();
        for cap in caps.iter() {
            let value = cap
                .map(|m| CollectionValue::String(m.as_str().to_owned()))
                .unwrap_or(CollectionValue::Null);
            list.push(value).await?;
        }

        Ok(CollectionValue::List(list))
    }

    async fn build_named_capture_map(
        &self,
        caps: &regex::Captures<'_>,
    ) -> Result<CollectionValue, String> {
        let map = MemoryMapCollection::new_ref();

        for name in self.pattern.capture_names().flatten() {
            let value = caps
                .name(name)
                .map(|m| CollectionValue::String(m.as_str().to_owned()))
                .unwrap_or(CollectionValue::Null);
            map.insert(name, value).await?;
        }

        Ok(CollectionValue::Map(map))
    }
}

#[async_trait::async_trait]
impl CommandExecutor for MatchRegexCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        // First evaluate the value
        let value = self.value.evaluate_str(context).await?;

        if self.capture_targets.positional.is_none() && self.capture_targets.named.is_none() {
            return Ok(if self.pattern.is_match(&value) {
                CommandResult::success_with_value(CollectionValue::Bool(true))
            } else {
                CommandResult::error_with_value(CollectionValue::Bool(false))
            });
        }
        if let Some(caps) = self.pattern.captures(&value) {
            if let Some(name) = &self.capture_targets.positional {
                let capture_list = Self::build_capture_list(&caps).await?;
                // TODO: Add env level support, such as --capture export/local name
                context.env().set(name, capture_list, None).await?;
            }
            if let Some(name) = &self.capture_targets.named {
                let capture_map = self.build_named_capture_map(&caps).await?;
                context.env().set(name, capture_map, None).await?;
            }

            Ok(CommandResult::success_with_value(CollectionValue::Bool(
                true,
            )))
        } else {
            Ok(CommandResult::error_with_value(CollectionValue::Bool(
                false,
            )))
        }
    }
}

#[derive(Clone, Copy)]
struct TemplateMatchDefaults {
    separator: char,
    ignore_case: bool,
}

pub struct MatchPathCommandParser {
    cmd: Command,
}

impl MatchPathCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("match-path")
            .about("Match a path-like value using segment templates. Supports optional capture.")
            .after_help(
                r#"
Arguments:
  <value>      The path-like string to match.
  <pattern>    The template pattern to match against.

Options:
  --capture name   Store template match results into a fresh List variable accessible as name[0], name[1], ...
  --capture-named name   Store named template captures into a fresh Map variable accessible as name.key
  --ignore-case    Perform case-insensitive matching (default is case-sensitive)

Behavior:
  - Uses '/' as the default segment separator.
  - Pattern is evaluated dynamically at runtime.
  - `{name}` captures text inside a single segment and never crosses '/'.
  - `**` matches the remaining segments and must appear as the last segment.
  - If --capture is provided, match results are saved into a fresh List as:
      name[0] is the full matched text,
      name[1] is the first template capture,
      name[2] is the second template capture, etc.
  - If --capture-named is provided, each `{name}` capture is saved into a fresh Map entry.
  - Matching is case-sensitive by default.

Examples:
  match-path $REQ.path "/kapi/{service_id}/**"
  match-path --capture parts $REQ.path "${route_prefix}/{node}/{plane}/**"
  match-path --capture-named route $REQ.path "${route_prefix}/{node}/{plane}/**"
"#,
            )
            .arg(
                Arg::new("ignore_case")
                    .long("ignore-case")
                    .action(ArgAction::SetTrue)
                    .help("Perform case-insensitive matching (default is case-sensitive)"),
            )
            .arg(
                Arg::new("capture")
                    .long("capture")
                    .value_name("name")
                    .help("Store template match results into a fresh List variable"),
            )
            .arg(
                Arg::new("capture_named")
                    .long("capture-named")
                    .value_name("name")
                    .help("Store named template captures into a fresh Map variable"),
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The input string or variable to match"),
            )
            .arg(
                Arg::new("pattern")
                    .required(true)
                    .help("The template pattern"),
            );

        Self { cmd }
    }
}

impl CommandParser for MatchPathCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        parse_template_match_command(
            &self.cmd,
            "match-path",
            str_args,
            args,
            TemplateMatchDefaults {
                separator: '/',
                ignore_case: false,
            },
            Some("ignore_case"),
            None,
        )
    }
}

pub struct MatchHostCommandParser {
    cmd: Command,
}

impl MatchHostCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("match-host")
            .about("Match a host-like value using segment templates. Supports optional capture.")
            .after_help(
                r#"
Arguments:
  <value>      The host-like string to match.
  <pattern>    The template pattern to match against.

Options:
  --capture name     Store template match results into a fresh List variable accessible as name[0], name[1], ...
  --capture-named name   Store named template captures into a fresh Map variable accessible as name.key
  --no-ignore-case   Perform case-sensitive matching (default is case-insensitive)

Behavior:
  - Uses '.' as the default segment separator.
  - Pattern is evaluated dynamically at runtime.
  - `{name}` captures text inside a single host label and never crosses '.'.
  - `**` matches the remaining labels and must appear as the last segment.
  - If --capture is provided, match results are saved into a fresh List as:
      name[0] is the full matched text,
      name[1] is the first template capture,
      name[2] is the second template capture, etc.
  - If --capture-named is provided, each `{name}` capture is saved into a fresh Map entry.
  - Matching is case-insensitive by default.

Examples:
  match-host $REQ.host "{app}.${THIS_ZONE_HOST}"
  match-host --capture host $REQ.host "{app}-${THIS_ZONE_HOST}"
  match-host --capture-named host $REQ.host "{app}-${THIS_ZONE_HOST}"
"#,
            )
            .arg(
                Arg::new("no_ignore_case")
                    .long("no-ignore-case")
                    .action(ArgAction::SetTrue)
                    .help("Perform case-sensitive matching (default is case-insensitive)"),
            )
            .arg(
                Arg::new("capture")
                    .long("capture")
                    .value_name("name")
                    .help("Store template match results into a fresh List variable"),
            )
            .arg(
                Arg::new("capture_named")
                    .long("capture-named")
                    .value_name("name")
                    .help("Store named template captures into a fresh Map variable"),
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The input string or variable to match"),
            )
            .arg(
                Arg::new("pattern")
                    .required(true)
                    .help("The template pattern"),
            );

        Self { cmd }
    }
}

impl CommandParser for MatchHostCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        parse_template_match_command(
            &self.cmd,
            "match-host",
            str_args,
            args,
            TemplateMatchDefaults {
                separator: '.',
                ignore_case: true,
            },
            None,
            Some("no_ignore_case"),
        )
    }
}

fn parse_template_match_command(
    cmd: &Command,
    command_name: &str,
    str_args: Vec<&str>,
    args: &CommandArgs,
    defaults: TemplateMatchDefaults,
    ignore_case_flag: Option<&str>,
    no_ignore_case_flag: Option<&str>,
) -> Result<CommandExecutorRef, String> {
    let matches = cmd.clone().try_get_matches_from(&str_args).map_err(|e| {
        let msg = format!("Invalid {} command: {:?}, {}", command_name, str_args, e);
        error!("{}", msg);
        msg
    })?;

    let capture_targets = parse_capture_targets(&matches, args)?;

    let value_index = matches.index_of("value").ok_or_else(|| {
        let msg = format!("Value argument is required for {} command", command_name);
        error!("{}", msg);
        msg
    })?;
    let value = args[value_index].clone();

    let pattern_index = matches.index_of("pattern").ok_or_else(|| {
        let msg = format!("Pattern argument is required for {} command", command_name);
        error!("{}", msg);
        msg
    })?;
    let pattern = args[pattern_index].clone();

    let ignore_case = if let Some(flag) = ignore_case_flag {
        matches.get_flag(flag)
    } else if let Some(flag) = no_ignore_case_flag {
        !matches.get_flag(flag)
    } else {
        defaults.ignore_case
    };

    let exec = TemplateMatchCommandExecutor::new(
        command_name.to_owned(),
        value,
        pattern,
        capture_targets,
        defaults.separator,
        ignore_case,
    );
    Ok(Arc::new(Box::new(exec)))
}

pub struct TemplateMatchCommandExecutor {
    matcher: TemplateMatcher,
    capture_targets: MatchCaptureTargets,
    value: CommandArg,
    pattern: TemplateArg,
}

impl TemplateMatchCommandExecutor {
    pub fn new(
        command_name: String,
        value: CommandArg,
        pattern: CommandArg,
        capture_targets: MatchCaptureTargets,
        separator: char,
        ignore_case: bool,
    ) -> Self {
        let matcher = TemplateMatcher::new(command_name, separator, ignore_case);
        Self {
            pattern: matcher.prepare_pattern(pattern),
            value,
            capture_targets,
            matcher,
        }
    }

    async fn build_capture_list(
        full_match: &str,
        captures: &[&str],
    ) -> Result<CollectionValue, String> {
        let list = MemoryListCollection::new_ref();
        list.push(CollectionValue::String(full_match.to_owned()))
            .await?;
        for &capture in captures {
            list.push(CollectionValue::String(capture.to_owned()))
                .await?;
        }

        Ok(CollectionValue::List(list))
    }

    async fn build_named_capture_map(
        captures: &std::collections::HashMap<&str, &str>,
    ) -> Result<CollectionValue, String> {
        let map = MemoryMapCollection::new_ref();
        for (&name, &value) in captures {
            map.insert(name, CollectionValue::String(value.to_owned()))
                .await?;
        }

        Ok(CollectionValue::Map(map))
    }
}

#[async_trait::async_trait]
impl CommandExecutor for TemplateMatchCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let value = self.value.evaluate_str(context).await?;
        let pattern = self.pattern.evaluate(context).await?;

        let segments = self.matcher.segments(&pattern)?;
        let mode = CaptureMode {
            positional: self.capture_targets.positional.is_some(),
            named: self.capture_targets.named.is_some(),
        };
        if let Some(result) = self.matcher.match_template(&value, &segments, mode) {
            if let Some(name) = &self.capture_targets.positional {
                let capture_list = Self::build_capture_list(&value, &result.positional).await?;
                context.env().set(name, capture_list, None).await?;
            }
            if let Some(name) = &self.capture_targets.named {
                let capture_map = Self::build_named_capture_map(&result.named).await?;
                context.env().set(name, capture_map, None).await?;
            }

            Ok(CommandResult::success_with_value(CollectionValue::Bool(
                true,
            )))
        } else {
            Ok(CommandResult::error_with_value(CollectionValue::Bool(
                false,
            )))
        }
    }
}

// EQ command, like: eq REQ_HEADER.host "localhost"; eq --ignore-case REQ_HEADER.host "LOCALHOST"; eq --loose 1 "1"
pub struct EQCommandParser {
    cmd: Command,
}

impl EQCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("eq")
            .about("Compare two values for equality (strict typed by default).")
            .after_help(
                r#"
Compare two values for equality.

Arguments:
  <value1>        First value to compare
  <value2>        Second value to compare

Options:
  --ignore-case   Perform case-insensitive comparison (string-string only)
  --loose         Enable loose comparison for string/number

By default, eq uses strict typed comparison:
  - Same-type scalar values are compared directly
  - Different types are not equal (e.g. Number(1) != String("1"))

Examples:
  eq 1 1
  eq 1 "1"              # false under strict mode
  eq --loose 1 "1"      # true under loose mode
  eq "host" "host"
  eq --ignore-case "Host" "HOST"
"#,
            )
            .arg(
                Arg::new("ignore_case")
                    .long("ignore-case")
                    .short('i')
                    .action(ArgAction::SetTrue)
                    .help("Enable case-insensitive comparison"),
            )
            .arg(
                Arg::new("loose")
                    .long("loose")
                    .short('l')
                    .action(ArgAction::SetTrue)
                    .help("Enable loose comparison for string/number"),
            )
            .arg(
                Arg::new("value1")
                    .required(true)
                    .help("The first value to compare"),
            )
            .arg(
                Arg::new("value2")
                    .required(true)
                    .help("The second value to compare"),
            );

        Self { cmd }
    }
}

impl CommandParser for EQCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid eq command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let ignore_case = matches.get_flag("ignore_case");
        let loose = matches.get_flag("loose");

        let value_index1 = matches.index_of("value1").ok_or_else(|| {
            let msg = "Value1 argument is required for eq command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value1 = ComparisonOperand::new(&args[value_index1]);

        let value_index2 = matches.index_of("value2").ok_or_else(|| {
            let msg = "Value2 argument is required for eq command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value2 = ComparisonOperand::new(&args[value_index2]);

        if let (ComparisonOperand::Fixed(a), ComparisonOperand::Fixed(b)) = (&value1, &value2) {
            let equal = EQCommandExecutor::compare_values(ignore_case, loose, a, b);
            return Ok(constant_command(comparison_result(equal)));
        }

        let cmd = EQCommandExecutor {
            ignore_case,
            loose,
            value1,
            value2,
        };

        Ok(Arc::new(Box::new(cmd)))
    }
}

// EQ command executer
pub struct EQCommandExecutor {
    pub ignore_case: bool, // Whether to ignore case, default is false
    pub loose: bool,       // Whether to use loose comparison across scalar types
    value1: ComparisonOperand,
    value2: ComparisonOperand,
}

fn comparison_result(matched: bool) -> CommandResult {
    let value = CollectionValue::Bool(matched);
    if matched {
        CommandResult::success_with_value(value)
    } else {
        CommandResult::error_with_value(value)
    }
}

impl EQCommandExecutor {
    fn parse_number_literal(raw: &str) -> Option<f64> {
        let trimmed = raw.trim();
        if let Ok(v) = trimmed.parse::<i64>() {
            return Some(v as f64);
        }
        if let Ok(v) = trimmed.parse::<f64>() {
            return Some(v);
        }
        None
    }

    fn as_loose_number(value: &CollectionValue) -> Option<f64> {
        match value {
            CollectionValue::Number(v) => Some(v.as_f64()),
            CollectionValue::String(s) => Self::parse_number_literal(s),
            _ => None,
        }
    }

    fn compare_strict_with_options(
        ignore_case: bool,
        left: &CollectionValue,
        right: &CollectionValue,
    ) -> bool {
        if ignore_case
            && let (CollectionValue::String(lhs), CollectionValue::String(rhs)) = (left, right)
        {
            return lhs.eq_ignore_ascii_case(rhs);
        }

        left == right
    }

    fn compare_loose_with_options(
        ignore_case: bool,
        left: &CollectionValue,
        right: &CollectionValue,
    ) -> bool {
        if let (CollectionValue::String(lhs), CollectionValue::String(rhs)) = (left, right) {
            return if ignore_case {
                lhs.eq_ignore_ascii_case(rhs)
            } else {
                lhs == rhs
            };
        }

        if left.is_null() || right.is_null() {
            return left.is_null() && right.is_null();
        }

        if let (CollectionValue::Number(lhs), CollectionValue::Number(rhs)) = (left, right) {
            return lhs.as_f64() == rhs.as_f64();
        }

        if let (CollectionValue::Bool(lhs), CollectionValue::Bool(rhs)) = (left, right) {
            return lhs == rhs;
        }

        if let (CollectionValue::String(_), CollectionValue::Number(_))
        | (CollectionValue::Number(_), CollectionValue::String(_)) = (left, right)
            && let (Some(lhs), Some(rhs)) =
                (Self::as_loose_number(left), Self::as_loose_number(right))
        {
            return lhs == rhs;
        }

        left == right
    }

    pub fn compare_values(
        ignore_case: bool,
        loose: bool,
        left: &CollectionValue,
        right: &CollectionValue,
    ) -> bool {
        if loose {
            Self::compare_loose_with_options(ignore_case, left, right)
        } else {
            Self::compare_strict_with_options(ignore_case, left, right)
        }
    }
}

#[async_trait::async_trait]
impl CommandExecutor for EQCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let value1 = self.value1.evaluate(context).await?;
        let value2 = self.value2.evaluate(context).await?;
        Ok(comparison_result(Self::compare_values(
            self.ignore_case,
            self.loose,
            &value1,
            &value2,
        )))
    }
}

// NE command, like: ne REQ_HEADER.host "localhost"; ne --ignore-case REQ_HEADER.host "LOCALHOST"
pub struct NECommandParser {
    cmd: Command,
}

impl NECommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("ne")
            .about("Compare two values for inequality (strict typed by default).")
            .after_help(
                r#"
Compare two values for inequality.

Arguments:
  <value1>        First value to compare
  <value2>        Second value to compare

Options:
  --ignore-case   Perform case-insensitive comparison (string-string only)
  --loose         Enable loose comparison for string/number

By default, ne uses strict typed comparison.
Use --loose to enable string/number loose comparison.
"#,
            )
            .arg(
                Arg::new("ignore_case")
                    .long("ignore-case")
                    .short('i')
                    .action(ArgAction::SetTrue)
                    .help("Enable case-insensitive comparison"),
            )
            .arg(
                Arg::new("loose")
                    .long("loose")
                    .short('l')
                    .action(ArgAction::SetTrue)
                    .help("Enable loose comparison for string/number"),
            )
            .arg(
                Arg::new("value1")
                    .required(true)
                    .help("The first value to compare"),
            )
            .arg(
                Arg::new("value2")
                    .required(true)
                    .help("The second value to compare"),
            );

        Self { cmd }
    }
}

impl CommandParser for NECommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid ne command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let ignore_case = matches.get_flag("ignore_case");
        let loose = matches.get_flag("loose");

        let value_index1 = matches.index_of("value1").ok_or_else(|| {
            let msg = "Value1 argument is required for ne command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value1 = ComparisonOperand::new(&args[value_index1]);

        let value_index2 = matches.index_of("value2").ok_or_else(|| {
            let msg = "Value2 argument is required for ne command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value2 = ComparisonOperand::new(&args[value_index2]);

        if let (ComparisonOperand::Fixed(a), ComparisonOperand::Fixed(b)) = (&value1, &value2) {
            let equal = EQCommandExecutor::compare_values(ignore_case, loose, a, b);
            return Ok(constant_command(comparison_result(!equal)));
        }

        let cmd = NECommandExecutor {
            ignore_case,
            loose,
            value1,
            value2,
        };

        Ok(Arc::new(Box::new(cmd)))
    }
}

pub struct NECommandExecutor {
    pub ignore_case: bool,
    pub loose: bool,
    value1: ComparisonOperand,
    value2: ComparisonOperand,
}

#[async_trait::async_trait]
impl CommandExecutor for NECommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let value1 = self.value1.evaluate(context).await?;
        let value2 = self.value2.evaluate(context).await?;

        let eq = EQCommandExecutor::compare_values(self.ignore_case, self.loose, &value1, &value2);

        Ok(comparison_result(!eq))
    }
}

pub struct OneOfCommandParser {
    cmd: Command,
}

impl OneOfCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("oneof")
            .about("Check whether a value equals any candidate value.")
            .after_help(
                r#"
Check whether a value equals any candidate.

Arguments:
  <value>           The value to compare.
  <candidate>...    One or more candidate values.

Options:
  --ignore-case     Perform case-insensitive comparison (string-string only)
  --loose           Enable loose comparison for string/number

Behavior:
  - Comparison semantics are identical to `eq`.
  - Candidates are evaluated from left to right.
  - Succeeds on the first matching candidate.
  - Returns error if no candidate matches.

Examples:
  oneof $REQ.path "/login" "/logout" "/refresh"
  oneof --ignore-case $REQ.method "get" "head"
  oneof --loose $REQ.port 80 "443"
"#,
            )
            .arg(
                Arg::new("ignore_case")
                    .long("ignore-case")
                    .short('i')
                    .action(ArgAction::SetTrue)
                    .help("Enable case-insensitive comparison"),
            )
            .arg(
                Arg::new("loose")
                    .long("loose")
                    .short('l')
                    .action(ArgAction::SetTrue)
                    .help("Enable loose comparison for string/number"),
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The value to compare"),
            )
            .arg(
                Arg::new("candidates")
                    .required(true)
                    .num_args(1..)
                    .help("One or more candidate values"),
            );

        Self { cmd }
    }
}

impl CommandParser for OneOfCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid oneof command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let ignore_case = matches.get_flag("ignore_case");
        let loose = matches.get_flag("loose");

        let value_index = matches.index_of("value").ok_or_else(|| {
            let msg = "Value argument is required for oneof command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value = ComparisonOperand::new(&args[value_index]);

        let candidates = matches
            .indices_of("candidates")
            .ok_or_else(|| {
                let msg = "At least one candidate is required for oneof command".to_string();
                error!("{}", msg);
                msg
            })?
            .map(|index| ComparisonOperand::new(&args[index]))
            .collect::<Vec<_>>();

        if let ComparisonOperand::Fixed(lhs) = &value
            && candidates
                .iter()
                .all(|arg| matches!(arg, ComparisonOperand::Fixed(_)))
        {
            let found = candidates.iter().any(|arg| {
                matches!(arg, ComparisonOperand::Fixed(rhs)
                    if EQCommandExecutor::compare_values(ignore_case, loose, lhs, rhs))
            });
            return Ok(constant_command(comparison_result(found)));
        }

        let cmd = OneOfCommandExecutor {
            ignore_case,
            loose,
            value,
            candidates,
        };

        Ok(Arc::new(Box::new(cmd)))
    }
}

pub struct OneOfCommandExecutor {
    pub ignore_case: bool,
    pub loose: bool,
    value: ComparisonOperand,
    candidates: Vec<ComparisonOperand>,
}

#[async_trait::async_trait]
impl CommandExecutor for OneOfCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let value = self.value.evaluate(context).await?;

        for candidate in &self.candidates {
            let candidate_value = candidate.evaluate(context).await?;
            if EQCommandExecutor::compare_values(
                self.ignore_case,
                self.loose,
                &value,
                &candidate_value,
            ) {
                return Ok(comparison_result(true));
            }
        }

        Ok(comparison_result(false))
    }
}

#[derive(Clone, Copy)]
enum NumberCompareOp {
    Gt,
    Ge,
    Lt,
    Le,
}

impl NumberCompareOp {
    fn compare(&self, left: f64, right: f64) -> bool {
        match self {
            NumberCompareOp::Gt => left > right,
            NumberCompareOp::Ge => left >= right,
            NumberCompareOp::Lt => left < right,
            NumberCompareOp::Le => left <= right,
        }
    }
}

pub struct NumberCompareCommandParser {
    cmd: Command,
    op: NumberCompareOp,
}

impl NumberCompareCommandParser {
    fn new(name: &'static str, about: &'static str, op: NumberCompareOp) -> Self {
        let cmd = Command::new(name)
            .about(about)
            .arg(
                Arg::new("loose")
                    .long("loose")
                    .short('l')
                    .action(ArgAction::SetTrue)
                    .help("Enable loose number parsing for string/number"),
            )
            .arg(Arg::new("value1").required(true).help("The left value"))
            .arg(Arg::new("value2").required(true).help("The right value"));
        Self { cmd, op }
    }
}

impl CommandParser for NumberCompareCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!(
                    "Invalid {} command: {:?}, {}",
                    self.cmd.get_name(),
                    str_args,
                    e
                );
                error!("{}", msg);
                msg
            })?;

        let loose = matches.get_flag("loose");

        let value_index1 = matches.index_of("value1").ok_or_else(|| {
            let msg = format!(
                "Value1 argument is required for {} command",
                self.cmd.get_name()
            );
            error!("{}", msg);
            msg
        })?;
        let value1 = args[value_index1].clone();

        let value_index2 = matches.index_of("value2").ok_or_else(|| {
            let msg = format!(
                "Value2 argument is required for {} command",
                self.cmd.get_name()
            );
            error!("{}", msg);
            msg
        })?;
        let value2 = args[value_index2].clone();

        let cmd = NumberCompareCommandExecutor::new(self.op, loose, value1, value2);
        Ok(Arc::new(Box::new(cmd)))
    }
}

pub struct NumberCompareCommandExecutor {
    op: NumberCompareOp,
    loose: bool,
    value1: CommandArg,
    value2: CommandArg,
}

impl NumberCompareCommandExecutor {
    fn new(op: NumberCompareOp, loose: bool, value1: CommandArg, value2: CommandArg) -> Self {
        Self {
            op,
            loose,
            value1,
            value2,
        }
    }

    fn parse_number(value: &CollectionValue, loose: bool) -> Option<f64> {
        match value {
            CollectionValue::Number(v) => Some(v.as_f64()),
            CollectionValue::String(s) if loose => EQCommandExecutor::parse_number_literal(s),
            _ => None,
        }
    }
}

#[async_trait::async_trait]
impl CommandExecutor for NumberCompareCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        let value1 = self.value1.evaluate(context).await?;
        let value2 = self.value2.evaluate(context).await?;

        let matched = match (
            Self::parse_number(&value1, self.loose),
            Self::parse_number(&value2, self.loose),
        ) {
            (Some(left), Some(right)) => self.op.compare(left, right),
            _ => false,
        };

        if matched {
            Ok(CommandResult::success_with_value(CollectionValue::Bool(
                true,
            )))
        } else {
            Ok(CommandResult::error_with_value(CollectionValue::Bool(
                false,
            )))
        }
    }
}

pub fn create_gt_parser() -> NumberCompareCommandParser {
    NumberCompareCommandParser::new("gt", "Check whether value1 > value2.", NumberCompareOp::Gt)
}

pub fn create_ge_parser() -> NumberCompareCommandParser {
    NumberCompareCommandParser::new("ge", "Check whether value1 >= value2.", NumberCompareOp::Ge)
}

pub fn create_lt_parser() -> NumberCompareCommandParser {
    NumberCompareCommandParser::new("lt", "Check whether value1 < value2.", NumberCompareOp::Lt)
}

pub fn create_le_parser() -> NumberCompareCommandParser {
    NumberCompareCommandParser::new("le", "Check whether value1 <= value2.", NumberCompareOp::Le)
}

// Range command, like: range <var> <range_begin> <range_end>
pub struct RangeCommandParser {
    cmd: Command,
}

impl RangeCommandParser {
    pub fn new() -> Self {
        let cmd = Command::new("range")
            .about("Check if a variable's value is within a numeric range.")
            .after_help(
                r#"
Arguments:
  <value>     The variable or value to test
  <begin>     Inclusive lower bound.
  <end>       Inclusive upper bound.

Behavior:
  - All values are parsed as integers or floats automatically.
  - Mixed types (e.g., int + float) are supported (converted to float).
  - Returns true if value ∈ [begin, end].

Examples:
  range 5 1 10
  range 3.14 0.0 3.15
  range $REQ.port 1000 2000
"#,
            )
            .arg(
                Arg::new("value")
                    .required(true)
                    .help("The variable or value to test"),
            )
            .arg(
                Arg::new("begin")
                    .required(true)
                    .help("Range start (inclusive)"),
            )
            .arg(Arg::new("end").required(true).help("Range end (inclusive)"));

        Self { cmd }
    }
}

impl CommandParser for RangeCommandParser {
    fn group(&self) -> CommandGroup {
        CommandGroup::Match
    }

    fn help(&self, _name: &str, help_type: CommandHelpType) -> String {
        command_help(help_type, &self.cmd)
    }

    fn parse(
        &self,
        _context: &ParserContext,
        str_args: Vec<&str>,
        args: &CommandArgs,
    ) -> Result<CommandExecutorRef, String> {
        let matches = self
            .cmd
            .clone()
            .try_get_matches_from(&str_args)
            .map_err(|e| {
                let msg = format!("Invalid range command: {:?}, {}", str_args, e);
                error!("{}", msg);
                msg
            })?;

        let value_index = matches.index_of("value").ok_or_else(|| {
            let msg = "Value argument is required for range command".to_string();
            error!("{}", msg);
            msg
        })?;
        let value = args[value_index].clone();
        if value.is_literal()
            && let Err(e) = value.as_literal_str().unwrap().parse::<f64>()
        {
            let msg = format!("Invalid range command value: {:?}: {}", value, e);
            error!("{}", msg);
            return Err(msg);
        }

        // Get the range bounds and check they are valid numbers if is literal
        let begin_index = matches.index_of("begin").ok_or_else(|| {
            let msg = "Begin argument is required for range command".to_string();
            error!("{}", msg);
            msg
        })?;
        let begin = args[begin_index].clone();
        if begin.is_literal()
            && let Err(e) = begin.as_literal_str().unwrap().parse::<f64>()
        {
            let msg = format!("Invalid range command begin value: {:?}: {}", begin, e);
            error!("{}", msg);
            return Err(msg);
        }
        let end_index = matches.index_of("end").ok_or_else(|| {
            let msg = "End argument is required for range command".to_string();
            error!("{}", msg);
            msg
        })?;

        let end = args[end_index].clone();
        if end.is_literal()
            && let Err(e) = end.as_literal_str().unwrap().parse::<f64>()
        {
            let msg = format!("Invalid range command end value: {:?}: {}", end, e);
            error!("{}", msg);
            return Err(msg);
        }

        let cmd = RangeCommandExecutor::new(value, begin, end);
        Ok(Arc::new(Box::new(cmd)))
    }
}

// Range command executer
pub struct RangeCommandExecutor {
    pub value: CommandArg,
    pub min: CommandArg,
    pub max: CommandArg,
}

impl RangeCommandExecutor {
    pub fn new(value: CommandArg, min: CommandArg, max: CommandArg) -> Self {
        Self { value, min, max }
    }
}

#[async_trait::async_trait]
impl CommandExecutor for RangeCommandExecutor {
    async fn exec(&self, _context: &Context) -> Result<CommandResult, String> {
        // First evaluate the value, min and max
        let value = self.value.evaluate_number(_context).await?.as_f64();
        let min = self.min.evaluate_number(_context).await?.as_f64();
        let max = self.max.evaluate_number(_context).await?.as_f64();

        if value >= min && value <= max {
            Ok(CommandResult::success_with_value(CollectionValue::Bool(
                true,
            )))
        } else {
            Ok(CommandResult::error_with_value(CollectionValue::Bool(
                false,
            )))
        }
    }
}
