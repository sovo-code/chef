// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the CSS Minify operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// CSS Minify operation
///
/// Compresses Cascading Style Sheets (CSS) code by removing unnecessary
/// whitespace and optionally stripping comments.
struct CssMinify;

impl CssMinify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let text = String::from_utf8_lossy(&input);
        let preserve_comments = args.first().and_then(|a| a.as_bool()).unwrap_or(false);

        let result = minify_css(&text, preserve_comments);
        Ok(result.into_bytes())
    }
}

/// Minify CSS by collapsing whitespace and optionally stripping comments.
fn minify_css(input: &str, preserve_comments: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0;

    while i < len {
        let ch = chars[i];

        // Handle block comments
        if ch == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            let mut comment = String::from("/*");
            while i < len {
                comment.push(chars[i]);
                if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    comment.push('/');
                    i += 2;
                    break;
                }
                i += 1;
            }
            if preserve_comments {
                out.push_str(&comment);
            }
            continue;
        }

        // Handle strings in CSS (e.g. content:"...") - preserve them verbatim
        if ch == '"' || ch == '\'' {
            let quote = ch;
            out.push(ch);
            i += 1;
            while i < len {
                out.push(chars[i]);
                if chars[i] == quote {
                    i += 1;
                    break;
                }
                if chars[i] == '\\' && i + 1 < len {
                    i += 1;
                    out.push(chars[i]);
                }
                i += 1;
            }
            continue;
        }

        // Collapse whitespace
        if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
            // Emit a single space only if needed (not after { } ; or at start)
            if !out.is_empty() {
                let last = out.chars().last().unwrap_or(' ');
                if last != '{' && last != '}' && last != ';' && last != ':' && last != ',' {
                    // Peek ahead to see if next non-whitespace is a structural char
                    let mut j = i + 1;
                    while j < len
                        && (chars[j] == ' '
                            || chars[j] == '\t'
                            || chars[j] == '\n'
                            || chars[j] == '\r')
                    {
                        j += 1;
                    }
                    let next = if j < len { chars[j] } else { '\0' };
                    if next != '{' && next != '}' && next != ';' && next != ':' && next != ',' {
                        out.push(' ');
                    }
                }
            }
            i += 1;
            // skip remaining whitespace
            while i < len
                && (chars[i] == ' ' || chars[i] == '\t' || chars[i] == '\n' || chars[i] == '\r')
            {
                i += 1;
            }
            continue;
        }

        out.push(ch);
        i += 1;
    }

    out.trim().to_string()
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Params {
    preserve_comments: bool,
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("css_minify", self, data, max, |input, args| {
            CssMinify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("css_minify",3030,super::Text,super::Text).with_metadata(info!("code","Compresses Cascading Style Sheets (CSS) code by removing unnecessary whitespace and optionally stripping block comments.",["代码"],"a { color: red }","text"))}
