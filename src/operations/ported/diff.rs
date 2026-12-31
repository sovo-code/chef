// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Diff operation.
 * -----------------------------------------------------------------------------
 */

use similar::{ChangeTag, TextDiff};

use super::{Failure, Param};

/// Diff operation
///
/// Compares two inputs (separated by the specified delimiter) and highlights the differences.
struct Diff;

impl Diff {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input).to_string();

        let delim = args.first().and_then(|a| a.as_str()).unwrap_or("\\n\\n");
        let show_added = args.get(1).and_then(|a| a.as_bool()).unwrap_or(true);
        let show_removed = args.get(2).and_then(|a| a.as_bool()).unwrap_or(true);
        let show_subtraction = args.get(3).and_then(|a| a.as_bool()).unwrap_or(false);
        let ignore_whitespace = args.get(4).and_then(|a| a.as_bool()).unwrap_or(false);
        let ignore_case = args.get(5).and_then(|a| a.as_bool()).unwrap_or(false);

        let delim = delim
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t");
        let parts: Vec<&str> = input_str.splitn(3, &delim).collect();
        if parts.len() != 2 {
            return Err(Failure::InvalidInput(
                "Incorrect number of samples, perhaps you need to modify the sample delimiter or \
                 add more samples?"
                    .to_string(),
            ));
        }

        let sample_a = parts[0];
        let sample_b = parts[1];

        // Optionally normalize the strings
        let (a_work, b_work) = if ignore_case || ignore_whitespace {
            let mut a = sample_a.to_string();
            let mut b = sample_b.to_string();
            if ignore_whitespace {
                a = a.split_whitespace().collect::<Vec<_>>().join(" ");
                b = b.split_whitespace().collect::<Vec<_>>().join(" ");
            }
            if ignore_case {
                a = a.to_lowercase();
                b = b.to_lowercase();
            }
            (a, b)
        } else {
            (sample_a.to_string(), sample_b.to_string())
        };

        // Use similar crate for character-level diff
        let diff = TextDiff::from_chars(&a_work, &b_work);

        let mut output = String::new();

        for change in diff.iter_all_changes() {
            let text = change.value();
            let escaped = escape_html(text);
            match change.tag() {
                ChangeTag::Insert => {
                    if show_added {
                        output.push_str(&format!("<ins>{}</ins>", escaped));
                    }
                }
                ChangeTag::Delete => {
                    if show_removed {
                        output.push_str(&format!("<del>{}</del>", escaped));
                    }
                }
                ChangeTag::Equal => {
                    if !show_subtraction {
                        output.push_str(&escaped);
                    }
                }
            }
        }

        Ok(output.into_bytes())
    }
}

/// Escape HTML special characters.
fn escape_html(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#x27;".to_string(),
            _ => c.to_string(),
        })
        .collect()
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    sample_delimiter: String,
    show_added: bool,
    show_removed: bool,
    show_subtraction: bool,
    ignore_whitespace: bool,
    ignore_case: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            show_added: true,
            show_removed: true,
            show_subtraction: false,
            ignore_whitespace: false,
            ignore_case: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("diff", self, data, max, |input, args| {
            Diff.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("diff",3040,super::Text,super::Text).with_metadata(info!("text","Compares two inputs (separated by the specified delimiter) and highlights the differences between them.",["文本"],"abc\n\ndef","text"))}
