use super::helper::{EvaluatedString, PreparedString};
use crate::block::CommandArg;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

#[derive(Clone)]
pub(super) struct TemplateSegments(Vec<TemplatePatternSegment>);
pub(super) type TemplateArg = PreparedString<TemplateSegments>;

#[derive(Clone, Debug)]
enum TemplatePatternSegment {
    Template(Vec<TemplateFragment>),
    WildcardRest,
}

#[derive(Clone, Debug)]
enum TemplateFragment {
    Literal(String),
    Capture(String),
}

pub(super) struct CaptureMode {
    pub positional: bool,
    pub named: bool,
}

// Names live in the pattern, values in the input string. Only allocate the
// requested output(s). A predicate never pushes to either collection.
pub(super) struct TemplateMatchResult<'p, 'v> {
    mode: CaptureMode,
    pub positional: Vec<&'v str>,
    pub named: HashMap<&'p str, &'v str>,
    rest: Option<std::str::Split<'v, char>>,
}

pub(crate) struct TemplateMatcher {
    command_name: String,
    separator: char,
    ignore_case: bool,
}

impl TemplateMatcher {
    pub(crate) fn new(command_name: impl Into<String>, separator: char, ignore_case: bool) -> Self {
        Self {
            command_name: command_name.into(),
            separator,
            ignore_case,
        }
    }

    pub(super) fn command_name(&self) -> &str {
        &self.command_name
    }

    pub(super) fn prepare_pattern(&self, arg: CommandArg) -> TemplateArg {
        PreparedString::new(arg, |text| self.parse_pattern(text))
    }

    pub(super) fn prepare_replacement(&self, arg: CommandArg) -> TemplateArg {
        PreparedString::new(arg, |text| {
            text.split(self.separator)
                .map(|part| self.parse_replacement_segment(text, part))
                .collect::<Result<_, _>>()
                .map(TemplateSegments)
        })
    }

    fn parse_replacement_segment(
        &self,
        text: &str,
        part: &str,
    ) -> Result<TemplatePatternSegment, String> {
        if part == "**" {
            Ok(TemplatePatternSegment::WildcardRest)
        } else {
            self.parse_segment_template(text, part)
                .map(TemplatePatternSegment::Template)
        }
    }

    pub(super) fn segments<'a>(
        &self,
        pattern: &'a EvaluatedString<'_, TemplateSegments>,
    ) -> Result<Cow<'a, TemplateSegments>, String> {
        pattern
            .parse_or_borrow(|text| self.parse_pattern(text))
            .inspect_err(|e| error!("{}", e))
    }

    pub(super) fn match_template<'p, 'v>(
        &self,
        value: &'v str,
        pattern: &'p TemplateSegments,
        mode: CaptureMode,
    ) -> Option<TemplateMatchResult<'p, 'v>> {
        let mut input = value.split(self.separator);
        let mut result = TemplateMatchResult {
            mode,
            positional: Vec::new(),
            named: HashMap::new(),
            rest: None,
        };
        for segment in &pattern.0 {
            match segment {
                TemplatePatternSegment::WildcardRest => {
                    result.rest = Some(input);
                    return Some(result);
                }
                TemplatePatternSegment::Template(fragments) => {
                    let start = result.positional.len();
                    if !self.match_segment_from(fragments, input.next()?, 0, &mut result) {
                        return None;
                    }
                    // Captures are committed on successful recursion unwind.
                    result.positional[start..].reverse();
                }
            }
        }
        input.next().is_none().then_some(result)
    }

    pub(super) fn rewrite(
        &self,
        value: &str,
        pattern: &EvaluatedString<'_, TemplateSegments>,
        template: &EvaluatedString<'_, TemplateSegments>,
    ) -> Result<Option<String>, String> {
        let segments = self.segments(pattern)?;
        let mode = CaptureMode {
            positional: false,
            named: true,
        };
        let Some(result) = self.match_template(value, &segments, mode) else {
            return Ok(None);
        };

        let mut rewritten = String::with_capacity(value.len());
        // Empty segments still count. An empty wildcard, on the other hand,
        // emits no segments at all, even between two literals.
        let mut first = true;
        let mut begin_segment = |out: &mut String| {
            if !first {
                out.push(self.separator);
            }
            first = false;
        };
        let mut render = |segment: &TemplatePatternSegment| -> Result<(), String> {
            match segment {
                TemplatePatternSegment::WildcardRest => {
                    let Some(rest) = &result.rest else {
                        let msg = format!(
                            "{} template '{}' uses '**' but pattern '{}' does not capture remaining segments",
                            self.command_name, template.text, pattern.text
                        );
                        error!("{}", msg);
                        return Err(msg);
                    };
                    for part in rest.clone() {
                        begin_segment(&mut rewritten);
                        rewritten.push_str(part);
                    }
                }
                TemplatePatternSegment::Template(fragments) => {
                    begin_segment(&mut rewritten);
                    render_template_fragments(
                        fragments,
                        &result.named,
                        &template.text,
                        &mut rewritten,
                    )?;
                }
            }
            Ok(())
        };
        if let Some(segments) = template.parsed {
            for segment in &segments.0 {
                render(segment)?;
            }
        } else {
            // Parse and render in order. An unknown name can fail before a
            // syntax error in a later segment, and a miss skips both.
            for part in template.text.split(self.separator) {
                let segment = self
                    .parse_replacement_segment(&template.text, part)
                    .inspect_err(|e| error!("{}", e))?;
                render(&segment)?;
            }
        }
        Ok(Some(rewritten))
    }

    fn parse_pattern(&self, pattern: &str) -> Result<TemplateSegments, String> {
        let raw_segments: Vec<&str> = pattern.split(self.separator).collect();
        let mut segments = Vec::with_capacity(raw_segments.len());
        let mut seen_capture_names = HashSet::new();

        for (index, segment) in raw_segments.iter().enumerate() {
            if *segment == "**" {
                if index + 1 != raw_segments.len() {
                    return Err(format!(
                        "{} pattern '{}' contains '**' before the last segment",
                        self.command_name, pattern
                    ));
                }
                segments.push(TemplatePatternSegment::WildcardRest);
                continue;
            }

            let fragments = self.parse_segment_template(pattern, segment)?;
            for fragment in fragments.iter() {
                if let TemplateFragment::Capture(name) = fragment
                    && !seen_capture_names.insert(name.clone())
                {
                    return Err(format!(
                        "Invalid {} pattern '{}': duplicate capture name '{}'",
                        self.command_name, pattern, name
                    ));
                }
            }
            segments.push(TemplatePatternSegment::Template(fragments));
        }

        Ok(TemplateSegments(segments))
    }

    fn parse_segment_template(
        &self,
        pattern: &str,
        segment: &str,
    ) -> Result<Vec<TemplateFragment>, String> {
        let mut fragments = Vec::new();
        let mut literal_start = 0usize;
        let mut cursor = 0usize;

        while let Some(rel_open) = segment[cursor..].find('{') {
            let open = cursor + rel_open;
            if literal_start < open {
                fragments.push(TemplateFragment::Literal(
                    segment[literal_start..open].to_owned(),
                ));
            }

            let close = segment[open + 1..]
                .find('}')
                .map(|offset| open + 1 + offset)
                .ok_or_else(|| {
                    format!(
                        "Invalid {} pattern '{}': missing closing '}}' in segment '{}'",
                        self.command_name, pattern, segment
                    )
                })?;

            let name = &segment[open + 1..close];
            if !is_valid_template_capture_name(name) {
                return Err(format!(
                    "Invalid {} pattern '{}': capture name '{}' must match [A-Za-z_][A-Za-z0-9_]*",
                    self.command_name, pattern, name
                ));
            }

            fragments.push(TemplateFragment::Capture(name.to_owned()));
            cursor = close + 1;
            literal_start = cursor;
        }

        if literal_start < segment.len() {
            fragments.push(TemplateFragment::Literal(
                segment[literal_start..].to_owned(),
            ));
        }

        if fragments.is_empty() {
            fragments.push(TemplateFragment::Literal(String::new()));
        }

        Ok(fragments)
    }

    fn match_segment_from<'p, 'v>(
        &self,
        fragments: &'p [TemplateFragment],
        value: &'v str,
        offset: usize,
        result: &mut TemplateMatchResult<'p, 'v>,
    ) -> bool {
        let Some((fragment, remaining)) = fragments.split_first() else {
            return offset == value.len();
        };
        match fragment {
            TemplateFragment::Literal(literal) => {
                segment_starts_with(&value[offset..], literal, self.ignore_case)
                    && self.match_segment_from(remaining, value, offset + literal.len(), result)
            }
            TemplateFragment::Capture(name) => {
                let end = if remaining.is_empty() {
                    value.len()
                } else {
                    // Greedy, UTF-8 aligned, excluding the starting offset
                    // unless we're already at the end of the segment.
                    let mut candidates = std::iter::once(value.len()).chain(
                        value[offset..]
                            .char_indices()
                            .rev()
                            .take_while(|(index, _)| *index != 0)
                            .map(|(index, _)| offset + index),
                    );
                    let Some(end) = candidates
                        .find(|&end| self.match_segment_from(remaining, value, end, result))
                    else {
                        return false;
                    };
                    end
                };
                // No temporary capture objects or rollback for failed candidates.
                if result.mode.positional {
                    result.positional.push(&value[offset..end]);
                }
                if result.mode.named {
                    result.named.insert(name, &value[offset..end]);
                }
                true
            }
        }
    }
}

fn render_template_fragments(
    fragments: &[TemplateFragment],
    named_captures: &HashMap<&str, &str>,
    template: &str,
    rendered: &mut String,
) -> Result<(), String> {
    for fragment in fragments {
        match fragment {
            TemplateFragment::Literal(literal) => rendered.push_str(literal),
            TemplateFragment::Capture(name) => {
                let value = named_captures.get(name.as_str()).ok_or_else(|| {
                    let msg = format!(
                        "Invalid template '{}': unknown capture name '{}'",
                        template, name
                    );
                    error!("{}", msg);
                    msg
                })?;
                rendered.push_str(value);
            }
        }
    }

    Ok(())
}

fn is_valid_template_capture_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }

    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn segment_starts_with(value: &str, prefix: &str, ignore_case: bool) -> bool {
    match value.get(..prefix.len()) {
        Some(candidate) => segment_text_eq(candidate, prefix, ignore_case),
        None => false,
    }
}

fn segment_text_eq(left: &str, right: &str, ignore_case: bool) -> bool {
    if ignore_case {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}
