use crate::block::{CommandArg, CommandArgs};
use crate::chain::Context;
use crate::collection::CollectionValue;
use std::borrow::Cow;

/// One argument belonging to a linked command. Typed literals still need the
/// caller's coercion policy. Failed parses follow the runtime path so that a
/// skipped command never reports an error and evaluation order is unchanged.
pub(super) enum PreparedString<T> {
    Literal { text: String, parsed: T },
    Runtime(CommandArg),
}

pub(super) struct EvaluatedString<'a, T> {
    pub text: Cow<'a, str>,
    pub parsed: Option<&'a T>,
}

impl<T: Clone> EvaluatedString<'_, T> {
    pub fn parse_or_borrow(
        &self,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Result<Cow<'_, T>, String> {
        match self.parsed {
            Some(parsed) => Ok(Cow::Borrowed(parsed)),
            None => parse(&self.text).map(Cow::Owned),
        }
    }
}

impl<T> PreparedString<T> {
    // The parser must be side-effect free, including on invalid input.
    pub fn new(arg: CommandArg, parse: impl FnOnce(&str) -> Result<T, String>) -> Self {
        match arg {
            CommandArg::Literal(text) | CommandArg::StringLiteral(text) => match parse(&text) {
                Ok(parsed) => Self::Literal { text, parsed },
                Err(_) => Self::Runtime(CommandArg::StringLiteral(text)),
            },
            other => Self::Runtime(other),
        }
    }

    pub async fn evaluate(&self, context: &Context) -> Result<EvaluatedString<'_, T>, String> {
        Ok(match self {
            Self::Literal { text, parsed } => EvaluatedString {
                text: Cow::Borrowed(text),
                parsed: Some(parsed),
            },
            Self::Runtime(arg) => EvaluatedString {
                text: Cow::Owned(arg.evaluate_string(context).await?),
                parsed: None,
            },
        })
    }
}

/// Keep typed equality and lazy candidate evaluation while allowing the
/// comparison commands to borrow constant operands directly.
pub(super) enum ComparisonOperand {
    Fixed(CollectionValue),
    Dynamic(CommandArg),
}

impl ComparisonOperand {
    pub fn new(arg: &CommandArg) -> Self {
        match arg.literal_value() {
            Some(value) => Self::Fixed(value),
            None => Self::Dynamic(arg.clone()),
        }
    }

    pub async fn evaluate(&self, context: &Context) -> Result<Cow<'_, CollectionValue>, String> {
        match self {
            Self::Fixed(value) => Ok(Cow::Borrowed(value)),
            Self::Dynamic(arg) => arg.evaluate(context).await.map(Cow::Owned),
        }
    }
}

pub struct CommandArgHelper;

impl CommandArgHelper {
    pub fn parse_options<'a>(
        args: &'a [&'a str],
        options: &[&[&str]],
    ) -> Result<Vec<&'a str>, String> {
        let mut ret: Vec<&str> = vec![];
        let mut group_index = vec![];

        for arg in args {
            let arg = arg.trim();
            if !arg.starts_with('-') && !arg.starts_with("--") {
                break;
            }

            let opt = arg.trim_start_matches('-');
            let mut found = false;

            // Check by group
            for (index, group) in options.iter().enumerate() {
                if group.contains(&opt) {
                    if group_index.contains(&index) {
                        let msg = format!("Option '{}' already exists in group {}", arg, index);
                        error!("{}", msg);
                        return Err(msg);
                    }

                    // Add to group index
                    group_index.push(index);
                    ret.push(opt);
                    found = true;

                    break;
                }
            }

            if !found {
                // If not found in any group, return error
                let msg = format!("Invalid option '{}', expected one of {:?}", arg, options);
                error!("{}", msg);
                return Err(msg);
            }
        }

        Ok(ret)
    }

    pub fn check_origin_options(args: &CommandArgs, options: &[&[&str]]) -> Result<usize, String> {
        let mut group_index = vec![];
        let mut option_count = 0;

        for arg in args.iter() {
            if !arg.is_literal() {
                break;
            }

            let arg = arg.as_literal_str().unwrap();
            if !arg.starts_with('-') && !arg.starts_with("--") {
                break;
            }

            let opt = arg.trim_start_matches('-');
            option_count += 1;

            // Check by group
            let mut found = false;
            for (index, group) in options.iter().enumerate() {
                if group.contains(&opt) {
                    if group_index.contains(&index) {
                        let msg = format!("Option '{}' already exists in group {}", arg, index);
                        error!("{}", msg);
                        return Err(msg);
                    }

                    // Add to group index
                    group_index.push(index);
                    found = true;

                    break;
                }
            }

            if !found {
                // If not found in any group, return error
                let msg = format!("Invalid option '{}', expected one of {:?}", arg, options);
                error!("{}", msg);
                return Err(msg);
            }
        }

        Ok(option_count)
    }
}
