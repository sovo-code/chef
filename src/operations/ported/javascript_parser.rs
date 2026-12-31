// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JavaScript Parser operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use serde_json::{Value, json};
use swc_common::{FileName, SourceMap, comments::SingleThreadedComments, sync::Lrc};
use swc_ecma_parser::{EsSyntax, Parser, StringInput, Syntax, lexer::Lexer};

/// JavaScript Parser operation
struct JavaScriptParser;

impl JavaScriptParser {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let source =
            String::from_utf8(input).map_err(|error| Failure::InvalidInput(error.to_string()))?;
        let locations = args.first().and_then(Param::as_bool).unwrap_or(false);
        let ranges = args.get(1).and_then(Param::as_bool).unwrap_or(false);
        let include_tokens = args.get(2).and_then(Param::as_bool).unwrap_or(false);
        let include_comments = args.get(3).and_then(Param::as_bool).unwrap_or(false);
        let tolerate_errors = args.get(4).and_then(Param::as_bool).unwrap_or(false);

        let source_map: Lrc<SourceMap> = Default::default();
        let file =
            source_map.new_source_file(FileName::Custom("input.js".into()).into(), source.clone());
        let comments = SingleThreadedComments::default();
        let lexer = Lexer::new(
            Syntax::Es(EsSyntax {
                jsx: true,
                ..Default::default()
            }),
            Default::default(),
            StringInput::from(&*file),
            Some(&comments),
        );
        let mut parser = Parser::new_from(lexer);
        let parsed = parser.parse_program();
        let mut errors = parser
            .take_errors()
            .into_iter()
            .map(|error| format!("{:?}", error.kind()))
            .collect::<Vec<_>>();
        let program = match parsed {
            Ok(program) => program,
            Err(error) => {
                errors.push(format!("{:?}", error.kind()));
                if !tolerate_errors {
                    return Err(Failure::InvalidInput(errors.join("; ")));
                }
                swc_ecma_ast::Program::Script(swc_ecma_ast::Script {
                    span: Default::default(),
                    body: Vec::new(),
                    shebang: None,
                })
            }
        };
        if !tolerate_errors && !errors.is_empty() {
            return Err(Failure::InvalidInput(errors.join("; ")));
        }

        let mut output = serde_json::to_value(program)
            .map_err(|error| Failure::ProcessingError(error.to_string()))?;
        let line_starts = line_starts(&source);
        decorate_spans(&mut output, locations, ranges, &line_starts);
        let object = output
            .as_object_mut()
            .ok_or_else(|| Failure::ProcessingError("SWC returned a non-object AST".into()))?;

        if include_tokens {
            let lexer = Lexer::new(
                Syntax::Es(EsSyntax {
                    jsx: true,
                    ..Default::default()
                }),
                Default::default(),
                StringInput::from(&*file),
                None,
            );
            let mut tokens = lexer
                .map(|token| {
                    json!({
                        "type": format!("{:?}", token.token),
                        "span": { "start": token.span.lo.0, "end": token.span.hi.0 }
                    })
                })
                .collect::<Vec<_>>();
            for token in &mut tokens {
                decorate_spans(token, locations, ranges, &line_starts);
            }
            object.insert("tokens".into(), Value::Array(tokens));
        }
        if include_comments {
            let (leading, trailing) = comments.take_all();
            let mut collected = leading
                .borrow()
                .values()
                .chain(trailing.borrow().values())
                .flatten()
                .cloned()
                .map(|comment| serde_json::to_value(comment).unwrap())
                .collect::<Vec<_>>();
            collected.sort_by_key(|comment| comment["span"]["start"].as_u64().unwrap_or_default());
            for comment in &mut collected {
                decorate_spans(comment, locations, ranges, &line_starts);
            }
            object.insert("comments".into(), Value::Array(collected));
        }
        if tolerate_errors {
            object.insert("errors".into(), json!(errors));
        }
        serde_json::to_vec_pretty(&output)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}

fn line_starts(source: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(source.match_indices('\n').map(|(index, _)| index + 1))
        .collect()
}

fn decorate_spans(value: &mut Value, locations: bool, ranges: bool, lines: &[usize]) {
    match value {
        Value::Array(values) => {
            for value in values {
                decorate_spans(value, locations, ranges, lines);
            }
        }
        Value::Object(object) => {
            for child in object.values_mut() {
                decorate_spans(child, locations, ranges, lines);
            }
            let span = object.remove("span");
            if let Some(span) = span {
                let start = span["start"].as_u64().unwrap_or(1).saturating_sub(1) as usize;
                let end = span["end"].as_u64().unwrap_or(1).saturating_sub(1) as usize;
                if ranges {
                    object.insert("range".into(), json!([start, end]));
                }
                if locations {
                    object.insert(
                        "loc".into(),
                        json!({ "start": position(start, lines), "end": position(end, lines) }),
                    );
                }
            }
        }
        _ => {}
    }
}

fn position(offset: usize, lines: &[usize]) -> Value {
    let line = lines
        .partition_point(|start| *start <= offset)
        .saturating_sub(1);
    json!({ "line": line + 1, "column": offset.saturating_sub(lines[line]) })
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Params {
    location_info: bool,
    range_info: bool,
    include_tokens_array: bool,
    include_comments_array: bool,
    report_errors_and_try_to_continue: bool,
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("javascript_parser", self, data, max, |input, args| {
            JavaScriptParser.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("javascript_parser",4360,super::Bytes,super::Text).with_metadata(info!("code","Apply JavaScript Parser to local input.",["代码"],"let x=1;","text")).with_sample_args("{}")}
