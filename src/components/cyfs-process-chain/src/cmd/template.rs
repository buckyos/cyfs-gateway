use super::helper::{EvaluatedString, PreparedString};
use crate::block::CommandArg;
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

#[derive(Clone, Debug)]
struct TemplateCapture {
    name: String,
    value: String,
}

#[derive(Clone, Debug)]
pub(crate) struct TemplateMatchResult {
    positional_captures: Vec<String>,
    named_captures: HashMap<String, String>,
    rest_segments: Vec<String>,
    has_wildcard_rest: bool,
}

impl TemplateMatchResult {
    pub(crate) fn positional_captures(&self) -> &[String] {
        &self.positional_captures
    }

    pub(crate) fn named_captures(&self) -> &HashMap<String, String> {
        &self.named_captures
    }

    pub(crate) fn rest_segments(&self) -> &[String] {
        &self.rest_segments
    }

    pub(crate) fn has_wildcard_rest(&self) -> bool {
        self.has_wildcard_rest
    }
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

    pub(super) fn match_template(
        &self,
        value: &str,
        pattern: &EvaluatedString<'_, TemplateSegments>,
    ) -> Result<Option<TemplateMatchResult>, String> {
        let pattern_segments = pattern
            .parse_or_borrow(|text| self.parse_pattern(text))
            .inspect_err(|e| error!("{}", e))?;
        let value_segments: Vec<&str> = value.split(self.separator).collect();
        let mut positional_captures = Vec::new();
        let mut named_captures = HashMap::new();
        let mut value_index = 0usize;

        for segment in pattern_segments.0.iter() {
            match segment {
                TemplatePatternSegment::WildcardRest => {
                    let rest_segments = value_segments[value_index..]
                        .iter()
                        .map(|segment| (*segment).to_owned())
                        .collect();

                    return Ok(Some(TemplateMatchResult {
                        positional_captures,
                        named_captures,
                        rest_segments,
                        has_wildcard_rest: true,
                    }));
                }
                TemplatePatternSegment::Template(fragments) => {
                    if value_index >= value_segments.len() {
                        return Ok(None);
                    }
                    let segment_captures =
                        self.match_segment_template(fragments, value_segments[value_index])?;
                    let Some(segment_captures) = segment_captures else {
                        return Ok(None);
                    };

                    for capture in segment_captures {
                        positional_captures.push(capture.value.clone());
                        named_captures.insert(capture.name, capture.value);
                    }
                    value_index += 1;
                }
            }
        }

        if value_index == value_segments.len() {
            Ok(Some(TemplateMatchResult {
                positional_captures,
                named_captures,
                rest_segments: Vec::new(),
                has_wildcard_rest: false,
            }))
        } else {
            Ok(None)
        }
    }

    pub(super) fn rewrite(
        &self,
        value: &str,
        pattern: &EvaluatedString<'_, TemplateSegments>,
        template: &EvaluatedString<'_, TemplateSegments>,
    ) -> Result<Option<String>, String> {
        let Some(result) = self.match_template(value, pattern)? else {
            return Ok(None);
        };

        let mut rewritten_segments = Vec::new();
        let mut render = |segment: &TemplatePatternSegment| -> Result<(), String> {
            match segment {
                TemplatePatternSegment::WildcardRest => {
                    if !result.has_wildcard_rest() {
                        let msg = format!(
                            "{} template '{}' uses '**' but pattern '{}' does not capture remaining segments",
                            self.command_name, template.text, pattern.text
                        );
                        error!("{}", msg);
                        return Err(msg);
                    }
                    rewritten_segments.extend(result.rest_segments().iter().cloned());
                }
                TemplatePatternSegment::Template(fragments) => {
                    rewritten_segments.push(render_template_fragments(
                        fragments,
                        result.named_captures(),
                        &template.text,
                    )?);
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
        Ok(Some(rewritten_segments.join(&self.separator.to_string())))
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

    fn match_segment_template(
        &self,
        fragments: &[TemplateFragment],
        value: &str,
    ) -> Result<Option<Vec<TemplateCapture>>, String> {
        self.match_segment_from(fragments, value, 0, 0)
    }

    fn match_segment_from(
        &self,
        fragments: &[TemplateFragment],
        value: &str,
        fragment_index: usize,
        offset: usize,
    ) -> Result<Option<Vec<TemplateCapture>>, String> {
        if fragment_index == fragments.len() {
            return Ok((offset == value.len()).then(Vec::new));
        }

        match &fragments[fragment_index] {
            TemplateFragment::Literal(literal) => {
                if !segment_starts_with(&value[offset..], literal, self.ignore_case) {
                    return Ok(None);
                }

                self.match_segment_from(
                    fragments,
                    value,
                    fragment_index + 1,
                    offset + literal.len(),
                )
            }
            TemplateFragment::Capture(name) => {
                if fragment_index + 1 == fragments.len() {
                    return Ok(Some(vec![TemplateCapture {
                        name: name.clone(),
                        value: value[offset..].to_owned(),
                    }]));
                }

                for end in candidate_segment_end_offsets(value, offset) {
                    if let Some(mut rest) =
                        self.match_segment_from(fragments, value, fragment_index + 1, end)?
                    {
                        let mut captures = vec![TemplateCapture {
                            name: name.clone(),
                            value: value[offset..end].to_owned(),
                        }];
                        captures.append(&mut rest);
                        return Ok(Some(captures));
                    }
                }

                Ok(None)
            }
        }
    }
}

fn render_template_fragments(
    fragments: &[TemplateFragment],
    named_captures: &HashMap<String, String>,
    template: &str,
) -> Result<String, String> {
    let mut rendered = String::new();

    for fragment in fragments {
        match fragment {
            TemplateFragment::Literal(literal) => rendered.push_str(literal),
            TemplateFragment::Capture(name) => {
                let value = named_captures.get(name).ok_or_else(|| {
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

    Ok(rendered)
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

fn candidate_segment_end_offsets(value: &str, start: usize) -> Vec<usize> {
    let mut offsets = Vec::new();
    offsets.push(value.len());

    let tail = &value[start..];
    for (rel, _) in tail.char_indices() {
        if rel == 0 {
            continue;
        }
        offsets.push(start + rel);
    }

    offsets.sort_unstable();
    offsets.dedup();
    offsets.reverse();
    offsets
}
