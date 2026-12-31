// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Shuffle operation.
 * -----------------------------------------------------------------------------
 */

use rand::{seq::SliceRandom, thread_rng};

use super::{Failure, Param};

/// Shuffle operation
///
/// Randomly reorders input elements (lines by default).
struct Shuffle;

fn char_rep(s: &str) -> String {
    match s {
        "Line feed" => "\n".to_string(),
        "CRLF" => "\r\n".to_string(),
        "Space" => " ".to_string(),
        "Comma" => ",".to_string(),
        "Semi-colon" => ";".to_string(),
        "Colon" => ":".to_string(),
        "Tab" => "\t".to_string(),
        "Forward slash" => "/".to_string(),
        "Backslash" => "\\".to_string(),
        "None" => "".to_string(),
        other => other
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t"),
    }
}

impl Shuffle {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let text = String::from_utf8_lossy(&input).into_owned();
        if text.is_empty() {
            return Ok(input);
        }

        let delim_name = args.first().and_then(|a| a.as_str()).unwrap_or("Line feed");
        let delim = char_rep(delim_name);

        let mut parts: Vec<String> = if delim.is_empty() {
            text.chars().map(|c| c.to_string()).collect()
        } else {
            text.split(delim.as_str()).map(|s| s.to_string()).collect()
        };

        parts.shuffle(&mut thread_rng());

        let output = parts.join(delim.as_str());
        Ok(output.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    delimiter: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            delimiter: "Line feed".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("shuffle", self, data, max, |input, args| {
            Shuffle.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("shuffle",4290,super::Bytes,super::Text).with_metadata(info!("text","Randomly reorders input elements.",["文本"],"a\\nb\\nc","text")).variable_output().with_sample_args("{}")}
