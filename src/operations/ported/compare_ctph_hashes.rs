// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Compare CTPH hashes operation.
 * -----------------------------------------------------------------------------
 */

use super::ctph::similarity;
use super::{Failure, Param};

/// Compare CTPH Hashes operation
///
/// Compares two Context Triggered Piecewise Hashing (CTPH) fuzzy hashes to
/// determine the similarity between them on a scale of 0 to 100.
struct CompareCTPHHashes;

impl CompareCTPHHashes {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let delimiter = args.first().and_then(|a| a.as_str()).unwrap_or("Line feed");
        let delim_char = delimiter_char(delimiter);

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8 input".to_string()))?;

        let samples: Vec<&str> = input_str.splitn(2, &delim_char as &str).collect();
        if samples.len() != 2 {
            return Err(Failure::InvalidInput(
                "Incorrect number of samples. Expected exactly 2 hashes separated by the delimiter."
                    .to_string(),
            ));
        }

        let hash1 = samples[0].trim();
        let hash2 = samples[1].trim();

        let score = similarity(hash1, hash2);

        Ok(score.to_string().into_bytes())
    }
}

fn delimiter_char(name: &str) -> String {
    match name {
        "Line feed" => "\n".to_string(),
        "CRLF" => "\r\n".to_string(),
        "Space" => " ".to_string(),
        "Comma" => ",".to_string(),
        "Semi-colon" => ";".to_string(),
        other => other.to_string(),
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum DelimiterChoice {
    #[serde(rename = "Line feed")]
    V0,
    #[serde(rename = "CRLF")]
    V1,
    #[serde(rename = "Space")]
    V2,
    #[serde(rename = "Comma")]
    V3,
    #[serde(rename = "Semi-colon")]
    V4,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    delimiter: DelimiterChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            delimiter: DelimiterChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("compare_ctph_hashes", self, data, max, |input, args| {
            CompareCTPHHashes.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("compare_ctph_hashes",3790,super::Text,super::Text).with_metadata(info!("analysis","Compares two Context Triggered Piecewise Hashing (CTPH) fuzzy hashes to determine the similarity between them on a scale of 0 to 100.",["分析"],"3:Hn:Hn\n3:Hn:Hn","text"))}
