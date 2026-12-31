// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Syntax highlighter operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Syntax highlighter operation
struct SyntaxHighlighter;

impl SyntaxHighlighter {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let language = args
            .first()
            .and_then(|v| v.as_str())
            .unwrap_or("auto detect");
        let input_str = String::from_utf8_lossy(&input);

        // Note: CyberChef uses highlight.js which is not available as a direct dependency.
        // We provide a basic wrapper and escape the HTML.
        let escaped = html_escape::encode_safe(&input_str);

        let class = if language == "auto detect" {
            "".to_string()
        } else {
            format!(
                " class=\"language-{}\"",
                html_escape::encode_double_quoted_attribute(language)
            )
        };

        let result = format!("<pre><code{}>{}</code></pre>", class, escaped);

        Ok(result.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    language: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            language: "auto detect".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("syntax_highlighter", self, data, max, |input, args| {
            SyntaxHighlighter.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("syntax_highlighter",3380,super::Text,super::Text).with_metadata(info!("code","Escape source text and wrap it in a language-tagged HTML code block.",["代码"],"ABC","text"))}
