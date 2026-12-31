// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JavaScript Beautify operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// JavaScript Beautify operation
struct JavaScriptBeautify;

impl JavaScriptBeautify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let text = String::from_utf8_lossy(&input);
        let indent_str = args.first().and_then(|a| a.as_str()).unwrap_or("    ");

        let result = beautify_js(&text, indent_str);
        Ok(result.into_bytes())
    }
}

fn beautify_js(input: &str, indent: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    let mut depth: usize = 0;
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let ch = chars[i];

        match ch {
            '{' => {
                out.push('{');
                out.push('\n');
                depth += 1;
                for _ in 0..depth {
                    out.push_str(indent);
                }
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                // Trim trailing spaces from previous line's indent
                let trimmed = out.trim_end_matches(' ');
                let tlen = trimmed.len();
                out.truncate(tlen);
                if !out.ends_with('\n') {
                    out.push('\n');
                }

                for _ in 0..depth {
                    out.push_str(indent);
                }
                out.push('}');
                out.push('\n');
                for _ in 0..depth {
                    out.push_str(indent);
                }
            }
            ';' => {
                out.push(';');
                out.push('\n');
                for _ in 0..depth {
                    out.push_str(indent);
                }
            }
            '\n' | '\r' => {
                // Ignore existing newlines to reformat
            }
            _ => {
                out.push(ch);
            }
        }
        i += 1;
    }

    out.trim().to_string()
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    indent_string: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            indent_string: "    ".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("javascript_beautify", self, data, max, |input, args| {
            JavaScriptBeautify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("javascript_beautify",3430,super::Text,super::Text).with_metadata(info!("code","Parses and pretty prints valid JavaScript code. Note: This implementation uses heuristic-based formatting as a full JS parser is not available.",["代码"],"if(a){b();}","text"))}
