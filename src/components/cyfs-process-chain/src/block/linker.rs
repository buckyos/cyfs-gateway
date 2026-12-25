use super::exec::BlockExecuter;
use super::parser::BlockParser;
use super::types::{
    Block, CaseStatement, CommandArg, CommandItem, Expression, ForStatement, IfStatement, Line,
    MatchResultStatement, Statement,
};
use crate::chain::{Context, EnvManager, MissingVarPolicy, ParserContextRef};
use crate::cmd::CommandParserFactory;
use crate::collection::{CollectionValue, MemoryListCollection, MemoryMapCollection};
use std::borrow::Cow;
use std::collections::HashMap;

pub struct BlockCommandLinker {
    context: ParserContextRef,
    parser: CommandParserFactory,
}

impl BlockCommandLinker {
    pub fn new(context: ParserContextRef, parser: CommandParserFactory) -> Self {
        Self { context, parser }
    }

    pub async fn link(&self, block: &mut Block) -> Result<(), String> {
        self.link_with_paths(block, &mut LinkedVarPaths::default())
    }

    pub(crate) fn link_with_paths(
        &self,
        block: &mut Block,
        paths: &mut LinkedVarPaths,
    ) -> Result<(), String> {
        let mut pass = LinkPass {
            context: &self.context,
            parser: &self.parser,
            paths,
        };
        for line in &mut block.lines {
            pass.link_line(line)?;
        }

        Ok(())
    }
}

struct LinkPass<'a> {
    context: &'a ParserContextRef,
    parser: &'a CommandParserFactory,
    paths: &'a mut LinkedVarPaths,
}

impl LinkPass<'_> {
    fn link_line(&mut self, line: &mut Line) -> Result<(), String> {
        for statement in &mut line.statements {
            self.link_statement(statement)?;
        }

        Ok(())
    }

    fn link_statement(&mut self, statement: &mut Statement) -> Result<(), String> {
        if let Some(if_statement) = statement.if_statement.as_mut() {
            self.link_if_statement(if_statement)?;
            return Ok(());
        }
        if let Some(case_statement) = statement.case_statement.as_mut() {
            self.link_case_statement(case_statement)?;
            return Ok(());
        }
        if let Some(for_statement) = statement.for_statement.as_mut() {
            self.link_for_statement(for_statement)?;
            return Ok(());
        }
        if let Some(match_result_statement) = statement.match_result_statement.as_mut() {
            self.link_match_result_statement(match_result_statement)?;
            return Ok(());
        }

        // For each statement, we need to link the expressions
        for (_, expr, _) in &mut statement.expressions {
            self.link_expression(expr)?;
        }

        Ok(())
    }

    fn link_if_statement(&mut self, if_statement: &mut IfStatement) -> Result<(), String> {
        for branch in &mut if_statement.branches {
            for (_, expr, _) in &mut branch.condition {
                self.link_expression(expr)?;
            }
            for line in &mut branch.lines {
                self.link_line(line)?;
            }
        }

        if let Some(else_lines) = if_statement.else_lines.as_mut() {
            for line in else_lines {
                self.link_line(line)?;
            }
        }

        Ok(())
    }

    fn link_case_statement(&mut self, case_statement: &mut CaseStatement) -> Result<(), String> {
        if let Some(subject) = case_statement.subject.as_mut() {
            self.link_arg(subject)?;
        }

        for branch in &mut case_statement.branches {
            for (_, expr, _) in &mut branch.condition {
                self.link_expression(expr)?;
            }
            for line in &mut branch.lines {
                self.link_line(line)?;
            }
        }

        if let Some(else_lines) = case_statement.else_lines.as_mut() {
            for line in else_lines {
                self.link_line(line)?;
            }
        }

        Ok(())
    }

    fn link_for_statement(&mut self, for_statement: &mut ForStatement) -> Result<(), String> {
        self.link_arg(&mut for_statement.iterable)?;

        for line in &mut for_statement.lines {
            self.link_line(line)?;
        }

        Ok(())
    }

    fn link_match_result_statement(
        &mut self,
        match_result_statement: &mut MatchResultStatement,
    ) -> Result<(), String> {
        self.link_expression(match_result_statement.command.as_mut())?;

        if let Some(ok_branch) = match_result_statement.ok_branch.as_mut() {
            for line in &mut ok_branch.lines {
                self.link_line(line)?;
            }
        }

        if let Some(err_branch) = match_result_statement.err_branch.as_mut() {
            for line in &mut err_branch.lines {
                self.link_line(line)?;
            }
        }

        if let Some(control_branch) = match_result_statement.control_branch.as_mut() {
            for line in &mut control_branch.lines {
                self.link_line(line)?;
            }
        }

        Ok(())
    }

    fn link_expression(&mut self, expr: &mut Expression) -> Result<(), String> {
        match expr {
            Expression::Command(cmd) => {
                self.link_command(cmd)?;
            }
            Expression::Group(exprs) => {
                // For group expressions, we need to link each sub-expression
                for (_, sub_expr, _) in exprs {
                    self.link_expression(sub_expr)?;
                }
            }
        }

        Ok(())
    }

    fn link_arg(&mut self, arg: &mut CommandArg) -> Result<(), String> {
        match arg {
            CommandArg::Var(var) => self.paths.prepare(var),
            CommandArg::CommandSubstitution(expr) => self.link_expression(expr)?,
            _ => {}
        }
        Ok(())
    }

    fn link_command(&mut self, cmd: &mut CommandItem) -> Result<(), String> {
        // debug!("Linking command: {:?}", cmd.command);
        let mut parser = self.parser.get_parser(&cmd.command.name);
        if self
            .context
            .get_external_command(&cmd.command.name)
            .is_some_and(|external| external.overrides_builtin(&cmd.command.args))
        {
            parser = None;
        }
        if parser.is_none() {
            // Check if it's a external command
            if self
                .context
                .get_external_command(&cmd.command.name)
                .is_some()
            {
                info!(
                    "Command '{}' is an external command, using 'call' parser",
                    cmd.command.name
                );
                // It's an external command without 'call' keyword
                cmd.command
                    .args
                    .push_front(CommandArg::Literal("call".to_string()));
                cmd.command.name = "call".to_string();

                parser = self.parser.get_parser("call");
            }

            if parser.is_none() {
                let msg = format!("No parser for command: {}", cmd.command.name);
                error!("{}", msg);
                return Err(msg);
            }
        }

        for arg in cmd.command.args.iter_mut() {
            self.link_arg(arg)?;
        }

        let parser = parser.unwrap();
        match parser.parse_origin(self.context, &cmd.command.args) {
            Ok(executor) => {
                // debug!("Command linked: {:?}", cmd.command);
                cmd.executor = Some(executor);

                Ok(())
            }
            Err(e) => {
                let msg = format!("Failed to parse command: {:?} {}", cmd.command, e);
                error!("{}", msg);
                Err(msg)
            }
        }
    }
}

/*
pub struct DelayedCommandExecutor {
    context: ParserContextRef,
    parser: Arc<Box<dyn CommandParser>>,
    args: CommandArgs,
}

impl DelayedCommandExecutor {
    pub fn new(
        context: ParserContextRef,
        parser: Arc<Box<dyn CommandParser>>,
        args: CommandArgs,
    ) -> Self {
        Self {
            context,
            parser,
            args,
        }
    }
}

#[async_trait::async_trait]
impl CommandExecutor for DelayedCommandExecutor {
    async fn exec(&self, context: &Context) -> Result<CommandResult, String> {
        debug!("Executing delayed command with args: {:?}", self.args);

        // First exec embedded commands in args to got their values
        let mut resolved_args = Vec::with_capacity(self.args.len());
        for arg in &*self.args {
            let ret = CommandArgEvaluator::evaluate(arg, context)
                .await
                .map_err(|e| {
                    let msg = format!("Failed to evaluate command arg: {:?}, {}", arg, e);
                    error!("{}", msg);
                    msg
                })?;

            resolved_args.push(ret);
        }

        // Parse the command using the dynamic parser
        let executor =
            self.parser
                .parse_origin_with_context(&self.context, resolved_args, &self.args)?;
        executor.exec(context).await
    }
}

*/

// Owned by one linked manager. Cache syntax only, never a binding or value.
#[derive(Default)]
pub(crate) struct LinkedVarPaths {
    plain: HashMap<String, LinkedDotPath>,
}

impl LinkedVarPaths {
    fn prepare(&mut self, var: &str) {
        if var.contains('.')
            && !self.plain.contains_key(var)
            && let Some(path) = LinkedDotPath::parse(var)
        {
            self.plain.insert(var.to_owned(), path);
        }
    }

    // Keep a single boxed await in the common argument evaluator. Both
    // branches already need indirection for traversal or recursion.
    fn evaluate<'a>(
        &'a self,
        var: &'a str,
        context: &'a Context,
    ) -> futures::future::BoxFuture<'a, Result<VarEvalResult, String>> {
        match self.plain.get(var) {
            Some(path) => Box::pin(path.evaluate(var, context)),
            None => Box::pin(CommandArgEvaluator::evaluate_complex_var(var, context)),
        }
    }
}

// Only plain, non-optional dotted paths may use offsets into the original
// expression for both lookup and diagnostics. All other syntax stays lazy.
struct LinkedDotPath {
    root_end: usize,
    field_ends: Box<[usize]>,
}

impl LinkedDotPath {
    fn parse(var: &str) -> Option<Self> {
        let valid = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        let (root, fields) = var.split_once('.')?;
        if !valid(root) {
            return None;
        }
        let mut end = root.len();
        let mut field_ends = Vec::new();
        for field in fields.split('.') {
            if !valid(field) {
                return None;
            }
            end += 1 + field.len();
            field_ends.push(end);
        }
        Some(Self {
            root_end: root.len(),
            field_ends: field_ends.into_boxed_slice(),
        })
    }

    // The exact cache key supplies every field. A miss is diagnosed at the
    // attempted access, including the next field after a missing parent.
    async fn evaluate(&self, var: &str, context: &Context) -> Result<VarEvalResult, String> {
        let mut parent = &var[..self.root_end];
        let mut value = context
            .env()
            .simple_root_scope(parent, None)
            .get(parent)
            .await?;
        let mut start = self.root_end + 1;
        for &end in &self.field_ends {
            let key = &var[start..end];
            match CommandArgEvaluator::read_field(value, parent, key, end == var.len(), false)
                .await?
            {
                FieldRead::Next(next) => value = next,
                FieldRead::Missing => {
                    return Ok(CommandArgEvaluator::required_value(&var[..end], None));
                }
            }
            parent = key;
            start = end + 1;
        }
        Ok(CommandArgEvaluator::required_value(var, value))
    }
}

// Only the validated name survives linking. Never retain a scope, value,
// visitor or policy from the executor that happened to link the command.
pub(crate) struct LinkedRootVar(Box<str>);

impl LinkedRootVar {
    fn is_simple(key: &str) -> bool {
        !key.contains("??") && EnvManager::is_simple_root_key(key)
    }

    pub(crate) fn prepare(arg: &CommandArg) -> Option<Self> {
        let CommandArg::Var(key) = arg else {
            return None;
        };
        Self::is_simple(key).then(|| Self(key.as_str().into()))
    }

    // Return the Env future directly so the executor only stores one await.
    pub(crate) fn lookup(
        &self,
        context: &Context,
    ) -> impl Future<Output = Result<Option<CollectionValue>, String>> {
        let key = &*self.0;
        debug!("Resolving variable: {}", key);
        context.env().simple_root_scope(key, None).get(key)
    }

    pub(crate) fn resolve(
        &self,
        value: Option<CollectionValue>,
        missing: MissingVarPolicy,
    ) -> Result<CollectionValue, String> {
        let key = &*self.0;
        let value = match value {
            Some(value) => value,
            None => CommandArgEvaluator::missing_var(key, missing)?,
        };
        debug!("Evaluated command arg: Var({:?}), result: {:?}", key, value);
        Ok(value)
    }
}

pub struct CommandArgEvaluator {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VarPathSegment {
    Static(String),
    Dynamic(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VarPathAccessSegment {
    segment: VarPathSegment,
    optional: bool,
}

// A successful lookup may itself yield no value. In that case the next
// segment still has to be evaluated (it can be dynamic or optional).
enum FieldRead {
    Next(Option<CollectionValue>),
    Missing,
}

#[derive(Debug, Clone)]
enum VarEvalResult {
    Value(CollectionValue),
    Missing { key: String, explicit: bool },
}

impl CommandArgEvaluator {
    pub async fn evaluate_list(
        args: &[CommandArg],
        context: &Context,
    ) -> Result<Vec<CollectionValue>, String> {
        let mut results = Vec::with_capacity(args.len());
        for arg in args {
            // Mixed lists still evaluate dynamic arguments left to right.
            results.push(match arg.literal_value() {
                Some(value) => value,
                None => Self::evaluate(arg, context).await?,
            });
        }
        Ok(results)
    }

    fn find_matching_paren(input: &str, start: usize) -> Option<usize> {
        let mut depth = 0usize;
        for (offset, c) in input[start..].char_indices() {
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
                if depth == 0 {
                    return Some(start + offset);
                }
            }
        }
        None
    }

    fn find_matching_bracket(input: &str, start: usize) -> Option<usize> {
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let mut escaped = false;

        for (offset, c) in input[start..].char_indices() {
            if let Some(q) = quote {
                if escaped {
                    escaped = false;
                    continue;
                }

                if c == '\\' {
                    escaped = true;
                    continue;
                }

                if c == q {
                    quote = None;
                }

                continue;
            }

            if c == '"' || c == '\'' {
                quote = Some(c);
                continue;
            }

            if c == '[' {
                depth += 1;
            } else if c == ']' {
                depth -= 1;
                if depth == 0 {
                    return Some(start + offset);
                }
            }
        }

        None
    }

    fn escape_path_segment(segment: &str) -> String {
        let mut escaped = String::with_capacity(segment.len());
        for ch in segment.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\"),
                '.' => escaped.push_str("\\."),
                _ => escaped.push(ch),
            }
        }

        escaped
    }

    fn push_static_segment(
        segments: &mut Vec<VarPathAccessSegment>,
        current: &mut String,
        pending_optional: &mut bool,
    ) {
        if !current.is_empty() {
            segments.push(VarPathAccessSegment {
                segment: VarPathSegment::Static(std::mem::take(current)),
                optional: *pending_optional,
            });
            *pending_optional = false;
        }
    }

    fn parse_dynamic_segment(inner: &str) -> Result<VarPathSegment, String> {
        let inner = inner.trim();
        if let Some(inner_var) = inner.strip_prefix("${") {
            if !inner.ends_with('}') {
                let msg = format!("Invalid braced dynamic segment: {}", inner);
                error!("{}", msg);
                return Err(msg);
            }

            let inner_var = inner_var[..inner_var.len() - 1].trim();
            if inner_var.is_empty() {
                let msg = "Dynamic segment cannot be empty".to_string();
                error!("{}", msg);
                return Err(msg);
            }
            Ok(VarPathSegment::Dynamic(inner_var.to_string()))
        } else if let Some(inner_var) = inner.strip_prefix('$') {
            let inner_var = inner_var.trim();
            if inner_var.is_empty() {
                let msg = "Dynamic segment cannot be empty after '$'".to_string();
                error!("{}", msg);
                return Err(msg);
            }
            Ok(VarPathSegment::Dynamic(inner_var.to_string()))
        } else {
            Ok(VarPathSegment::Static(inner.to_string()))
        }
    }

    fn parse_bracket_segment(var: &str, start: usize) -> Result<(VarPathSegment, usize), String> {
        let end = Self::find_matching_bracket(var, start).ok_or_else(|| {
            let msg = format!("Unclosed bracket segment in variable: {}", var);
            error!("{}", msg);
            msg
        })?;

        let inner = var[start + 1..end].trim();
        if inner.is_empty() {
            return Ok((VarPathSegment::Static(String::new()), end + 1));
        }

        let first = inner.chars().next().unwrap();
        let last = inner.chars().last().unwrap();
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            let quoted = &inner[1..inner.len() - 1];
            let mut value = String::new();
            let mut escaped = false;
            for ch in quoted.chars() {
                if escaped {
                    value.push(ch);
                    escaped = false;
                    continue;
                }

                if ch == '\\' {
                    escaped = true;
                    continue;
                }

                value.push(ch);
            }

            if escaped {
                value.push('\\');
            }

            return Ok((VarPathSegment::Static(value), end + 1));
        }

        let segment = Self::parse_dynamic_segment(inner)?;
        Ok((segment, end + 1))
    }

    fn parse_var_path(var: &str) -> Result<Vec<VarPathAccessSegment>, String> {
        let mut i = 0usize;
        let mut current = String::new();
        let mut segments = Vec::new();
        let mut pending_optional = false;

        while i < var.len() {
            let ch = var[i..].chars().next().ok_or_else(|| {
                let msg = format!("Invalid variable path: {}", var);
                error!("{}", msg);
                msg
            })?;

            if ch == '\\' {
                i += ch.len_utf8();
                if i < var.len() {
                    let escaped = var[i..].chars().next().ok_or_else(|| {
                        let msg = format!("Invalid escape in variable path: {}", var);
                        error!("{}", msg);
                        msg
                    })?;
                    current.push(escaped);
                    i += escaped.len_utf8();
                } else {
                    current.push('\\');
                }

                continue;
            }

            if ch == '?' {
                let next = i + ch.len_utf8();
                if next < var.len() && var[next..].starts_with('.') {
                    if current.is_empty() && segments.is_empty() {
                        let msg = format!(
                            "Invalid optional access at beginning of variable path: {}",
                            var
                        );
                        error!("{}", msg);
                        return Err(msg);
                    }

                    Self::push_static_segment(&mut segments, &mut current, &mut pending_optional);
                    pending_optional = true;
                    i = next + 1;

                    // Optional legacy dynamic segment: a?.($var)
                    if i < var.len() && var[i..].starts_with('(') {
                        let end = Self::find_matching_paren(var, i).ok_or_else(|| {
                            let msg = format!("Unclosed dynamic segment in variable: {}", var);
                            error!("{}", msg);
                            msg
                        })?;
                        let inner = &var[i + 1..end];
                        segments.push(VarPathAccessSegment {
                            segment: Self::parse_dynamic_segment(inner)?,
                            optional: pending_optional,
                        });
                        pending_optional = false;
                        i = end + 1;
                    }
                    continue;
                }

                if next < var.len() && var[next..].starts_with('[') {
                    if current.is_empty() && segments.is_empty() {
                        let msg = format!(
                            "Invalid optional bracket access at beginning of variable path: {}",
                            var
                        );
                        error!("{}", msg);
                        return Err(msg);
                    }

                    Self::push_static_segment(&mut segments, &mut current, &mut pending_optional);
                    let (segment, next_index) = Self::parse_bracket_segment(var, next)?;
                    segments.push(VarPathAccessSegment {
                        segment,
                        optional: true,
                    });
                    pending_optional = false;
                    i = next_index;
                    continue;
                }
            }

            if ch == '.' {
                // Legacy dynamic segment syntax: a.($var) / a.(${var}) / a.(literal)
                let next_index = i + ch.len_utf8();
                if next_index < var.len() && var[next_index..].starts_with('(') {
                    Self::push_static_segment(&mut segments, &mut current, &mut pending_optional);

                    let end = Self::find_matching_paren(var, next_index).ok_or_else(|| {
                        let msg = format!("Unclosed dynamic segment in variable: {}", var);
                        error!("{}", msg);
                        msg
                    })?;
                    let inner = &var[next_index + 1..end];
                    segments.push(VarPathAccessSegment {
                        segment: Self::parse_dynamic_segment(inner)?,
                        optional: pending_optional,
                    });
                    pending_optional = false;
                    i = end + 1;
                    continue;
                }

                Self::push_static_segment(&mut segments, &mut current, &mut pending_optional);
                i += ch.len_utf8();
                continue;
            }

            if ch == '[' {
                Self::push_static_segment(&mut segments, &mut current, &mut pending_optional);

                let (segment, next_index) = Self::parse_bracket_segment(var, i)?;
                segments.push(VarPathAccessSegment {
                    segment,
                    optional: pending_optional,
                });
                pending_optional = false;
                i = next_index;
                continue;
            }

            current.push(ch);
            i += ch.len_utf8();
        }

        if pending_optional && current.is_empty() {
            let msg = format!("Invalid variable path ending with optional access: {}", var);
            error!("{}", msg);
            return Err(msg);
        }

        if !current.is_empty() {
            segments.push(VarPathAccessSegment {
                segment: VarPathSegment::Static(current),
                optional: pending_optional,
            });
        }

        if segments.is_empty() {
            let msg = format!("Variable path is empty: {}", var);
            error!("{}", msg);
            return Err(msg);
        }

        Ok(segments)
    }

    fn normalize_segment_list(segments: &[Cow<'_, str>]) -> String {
        segments
            .iter()
            .map(|segment| Self::escape_path_segment(segment))
            .collect::<Vec<_>>()
            .join(".")
    }

    fn parse_list_index(segment_key: &str, current_var_path: &str) -> Result<usize, String> {
        segment_key.parse::<usize>().map_err(|e| {
            let msg = format!(
                "Invalid list index '{}' while resolving '{}': {}",
                segment_key, current_var_path, e
            );
            warn!("{}", msg);
            msg
        })
    }

    async fn resolve_segment_key<'a>(
        segment: &'a VarPathSegment,
        current_var_path: &str,
        context: &Context,
    ) -> Result<Cow<'a, str>, String> {
        match segment {
            VarPathSegment::Static(value) => Ok(Cow::Borrowed(value)),
            VarPathSegment::Dynamic(expr) => {
                let policy = context.env().policy();
                let resolved = Self::evaluate_var_expression(expr, context).await?;
                match resolved {
                    VarEvalResult::Value(value) => {
                        value.try_as_str().map(|v| Cow::Owned(v.to_string()))
                    }
                    VarEvalResult::Missing { key, explicit } => {
                        if explicit || policy.missing_var == MissingVarPolicy::Lenient {
                            Ok(Cow::Borrowed(""))
                        } else {
                            let missing_key = if key.is_empty() {
                                expr.to_string()
                            } else {
                                key
                            };
                            let msg = format!(
                                "Dynamic segment variable '{}' not found while resolving '{}'",
                                missing_key, current_var_path
                            );
                            error!("{}", msg);
                            Err(msg)
                        }
                    }
                }
            }
        }
    }

    fn find_top_level_coalesce(expr: &str) -> Option<usize> {
        let mut i = 0usize;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut quote: Option<char> = None;
        let mut escaped = false;

        while i < expr.len() {
            let ch = expr[i..].chars().next()?;

            if let Some(q) = quote {
                i += ch.len_utf8();
                if escaped {
                    escaped = false;
                    continue;
                }

                if ch == '\\' {
                    escaped = true;
                    continue;
                }

                if ch == q {
                    quote = None;
                }
                continue;
            }

            if ch == '"' || ch == '\'' {
                quote = Some(ch);
                i += ch.len_utf8();
                continue;
            }

            if ch == '[' {
                bracket_depth += 1;
                i += ch.len_utf8();
                continue;
            }
            if ch == ']' {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += ch.len_utf8();
                continue;
            }

            if ch == '(' {
                paren_depth += 1;
                i += ch.len_utf8();
                continue;
            }
            if ch == ')' {
                paren_depth = paren_depth.saturating_sub(1);
                i += ch.len_utf8();
                continue;
            }

            if ch == '?'
                && bracket_depth == 0
                && paren_depth == 0
                && i + ch.len_utf8() < expr.len()
                && expr[i + ch.len_utf8()..].starts_with('?')
            {
                return Some(i);
            }

            i += ch.len_utf8();
        }

        None
    }

    fn should_parse_default_as_arg(expr: &str) -> bool {
        let expr = expr.trim_start();
        expr.starts_with('$') || expr.starts_with('"') || expr.starts_with('\'')
    }

    #[async_recursion::async_recursion]
    async fn evaluate_default_expression(
        expr: &str,
        context: &Context,
    ) -> Result<VarEvalResult, String> {
        let expr = expr.trim();
        if expr.is_empty() {
            let msg = "Default expression is empty".to_string();
            error!("{}", msg);
            return Err(msg);
        }

        if Self::should_parse_default_as_arg(expr) {
            let (rest, arg) = BlockParser::parse_arg(expr).map_err(|e| {
                let msg = format!("Invalid default expression '{}': {:?}", expr, e);
                error!("{}", msg);
                msg
            })?;

            if !rest.trim().is_empty() {
                let msg = format!(
                    "Invalid trailing content in default expression '{}': '{}'",
                    expr, rest
                );
                error!("{}", msg);
                return Err(msg);
            }

            if matches!(arg, CommandArg::CommandSubstitution(_)) {
                let msg = format!(
                    "Command substitution is not supported in default expression yet: '{}'",
                    expr
                );
                error!("{}", msg);
                return Err(msg);
            }

            let value = Self::evaluate(&arg, context).await?;
            return Ok(VarEvalResult::Value(value));
        }

        Self::evaluate_var_expression(expr, context).await
    }

    async fn read_field(
        value: Option<CollectionValue>,
        parent: &str,
        key: &str,
        last: bool,
        optional: bool,
    ) -> Result<FieldRead, String> {
        let next = match value {
            Some(CollectionValue::Map(map)) => map.get(key).await?,
            Some(CollectionValue::List(list)) => {
                let index = match Self::parse_list_index(key, parent) {
                    Ok(index) => index,
                    Err(_) if optional => return Ok(FieldRead::Missing),
                    Err(msg) => return Err(msg),
                };
                list.get(index).await?
            }
            Some(CollectionValue::Set(set)) if last => set
                .contains(key)
                .await?
                .then(|| CollectionValue::String(key.to_owned())),
            Some(CollectionValue::MultiMap(map)) if last => {
                map.get_many(key).await?.map(CollectionValue::Set)
            }
            Some(found) if !optional => {
                let msg = format!("Expected a map at '{}', found: {}", parent, found);
                warn!("{}", msg);
                return Err(msg);
            }
            _ => return Ok(FieldRead::Missing),
        };
        Ok(FieldRead::Next(next))
    }

    async fn evaluate_var_path(var: &str, context: &Context) -> Result<VarEvalResult, String> {
        let parsed = Self::parse_var_path(var)?;
        let mut resolved_segments = Vec::with_capacity(parsed.len());

        let first = parsed.first().ok_or_else(|| {
            let msg = format!("Variable path is empty: {}", var);
            error!("{}", msg);
            msg
        })?;
        if first.optional {
            let msg = format!(
                "Invalid optional access for root segment in variable path: {}",
                var
            );
            error!("{}", msg);
            return Err(msg);
        }

        let root_key = Self::resolve_segment_key(&first.segment, var, context).await?;
        resolved_segments.push(root_key.clone());

        let mut current_value = context.env().get(&root_key, None).await?;
        if parsed.len() == 1 {
            return match current_value {
                Some(value) => Ok(VarEvalResult::Value(value)),
                None => Ok(VarEvalResult::Missing {
                    key: Self::normalize_segment_list(&resolved_segments),
                    explicit: false,
                }),
            };
        }

        let mut current_key = root_key;
        for (index, access) in parsed.iter().enumerate().skip(1) {
            let segment_key = Self::resolve_segment_key(&access.segment, var, context).await?;
            resolved_segments.push(segment_key.clone());
            let is_last = index == parsed.len() - 1;

            match Self::read_field(
                current_value,
                &current_key,
                &segment_key,
                is_last,
                access.optional,
            )
            .await?
            {
                FieldRead::Next(next) => current_value = next,
                FieldRead::Missing => {
                    return Ok(VarEvalResult::Missing {
                        key: Self::normalize_segment_list(&resolved_segments),
                        explicit: access.optional,
                    });
                }
            }
            current_key = segment_key;
        }

        match current_value {
            Some(value) => Ok(VarEvalResult::Value(value)),
            None => Ok(VarEvalResult::Missing {
                key: Self::normalize_segment_list(&resolved_segments),
                explicit: parsed.last().map(|s| s.optional).unwrap_or(false),
            }),
        }
    }

    async fn evaluate_var_expression(
        var: &str,
        context: &Context,
    ) -> Result<VarEvalResult, String> {
        let var = var.trim();
        if LinkedRootVar::is_simple(var) {
            let scope = context.env().simple_root_scope(var, None);
            return Ok(Self::required_value(var, scope.get(var).await?));
        }
        context
            .process_chain_manager()
            .var_paths
            .evaluate(var, context)
            .await
    }

    fn missing_var(key: &str, policy: MissingVarPolicy) -> Result<CollectionValue, String> {
        match policy {
            MissingVarPolicy::Lenient => {
                warn!(
                    "Variable '{}' not found in context, using empty string",
                    key
                );
                Ok(CollectionValue::String(String::new()))
            }
            MissingVarPolicy::Strict => {
                let msg = format!("Variable '{}' not found in context", key);
                error!("{}", msg);
                Err(msg)
            }
        }
    }

    fn required_value(key: &str, value: Option<CollectionValue>) -> VarEvalResult {
        match value {
            Some(value) => VarEvalResult::Value(value),
            None => VarEvalResult::Missing {
                key: key.to_owned(),
                explicit: false,
            },
        }
    }

    async fn evaluate_complex_var(var: &str, context: &Context) -> Result<VarEvalResult, String> {
        if var.is_empty() {
            let msg = "Variable expression is empty".to_string();
            error!("{}", msg);
            return Err(msg);
        }

        if var.contains("??")
            && let Some(index) = Self::find_top_level_coalesce(var)
        {
            let lhs = var[..index].trim();
            let rhs = var[index + 2..].trim();
            if lhs.is_empty() || rhs.is_empty() {
                let msg = format!("Invalid coalesce expression: '{}'", var);
                error!("{}", msg);
                return Err(msg);
            }

            let lhs_value = Self::evaluate_var_expression(lhs, context).await?;
            return match lhs_value {
                VarEvalResult::Value(value) => Ok(VarEvalResult::Value(value)),
                VarEvalResult::Missing { .. } => {
                    Self::evaluate_default_expression(rhs, context).await
                }
            };
        }

        // Non-simple spellings without a path separator still use the
        // environment manager's original normalization and level lookup.
        if !var.contains(['.', '[', '\\']) {
            return Ok(Self::required_value(
                var,
                context.env().get(var, None).await?,
            ));
        }
        Self::evaluate_var_path(var, context).await
    }

    // Keep scalar and variable reads inline. Collection elements may in turn
    // be nested literals, so only recursive calls need indirection here.
    pub async fn evaluate(arg: &CommandArg, context: &Context) -> Result<CollectionValue, String> {
        let ret = match arg {
            CommandArg::Literal(value) => CollectionValue::String(value.clone()),
            CommandArg::StringLiteral(value) => CollectionValue::String(value.clone()),
            CommandArg::TypedLiteral(_, value) => value.clone(),
            CommandArg::ListLiteral(items) => {
                let list = MemoryListCollection::new_ref();
                for item in items {
                    list.push(Box::pin(Self::evaluate(item, context)).await?)
                        .await?;
                }
                CollectionValue::List(list)
            }
            CommandArg::MapLiteral(entries) => {
                let map = MemoryMapCollection::new_ref();
                for (key, value) in entries {
                    map.insert(key, Box::pin(Self::evaluate(value, context)).await?)
                        .await?;
                }
                CollectionValue::Map(map)
            }
            CommandArg::Var(var) => {
                debug!("Resolving variable: {}", var);
                let policy = context.env().policy();
                match Self::evaluate_var_expression(var, context).await? {
                    VarEvalResult::Value(value) => value,
                    VarEvalResult::Missing { key, explicit } => {
                        if explicit {
                            // Explicit optional access (?. / ?[]) suppresses strict missing-var errors.
                            CollectionValue::String(String::new())
                        } else {
                            Self::missing_var(&key, policy.missing_var)?
                        }
                    }
                }
            }
            CommandArg::CommandSubstitution(cmd) => {
                let ret = BlockExecuter::execute_expression(cmd, context).await?;
                if !ret.is_substitution_value() {
                    let msg = format!("Command substitution did not return a value: {:?}", cmd);
                    warn!("{}", msg);
                    return Err(msg);
                }

                ret.into_substitution_value().unwrap()
            }
        };

        debug!("Evaluated command arg: {:?}, result: {:?}", arg, ret);
        Ok(ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_simple_variable_arguments_can_link_as_roots() {
        for name in ["HOST", "REQ_host", "__value", "变量"] {
            let root = LinkedRootVar::prepare(&CommandArg::Var(name.into())).unwrap();
            assert_eq!(&*root.0, name);
            assert!(LinkedRootVar::prepare(&CommandArg::StringLiteral(name.into())).is_none());
        }
        for expr in [
            "",
            " HOST ",
            "REQ.host",
            "REQ?.host",
            "REQ[$field]",
            "a\\.b",
            "REQ.(key)",
            "missing??$HOST",
        ] {
            assert!(
                LinkedRootVar::prepare(&CommandArg::Var(expr.into())).is_none(),
                "{expr}"
            );
        }
    }

    #[test]
    fn linked_paths_only_reuse_static_syntax() {
        let mut paths = LinkedVarPaths::default();
        for var in [
            "REQ.ext.host",
            "REQ.ext.host",
            "REQ",
            "REQ[$key]",
            "REQ?.host",
            "REQ.host??other",
        ] {
            paths.prepare(var);
        }
        assert_eq!(paths.plain.len(), 1);
        let path = &paths.plain["REQ.ext.host"];
        assert_eq!(path.root_end, 3);
        assert_eq!(&*path.field_ends, &[7, 12]);
        assert!(LinkedDotPath::parse("_REQ.a-b.01").is_some());
        for expr in [
            ".a", "a.", "a..b", "a. b", "a.é", "a.(key)", "a.b[c]", "a.b?.c", "a.b??c", r"a.b\.c",
        ] {
            assert!(LinkedDotPath::parse(expr).is_none(), "{expr}");
        }
    }
}
