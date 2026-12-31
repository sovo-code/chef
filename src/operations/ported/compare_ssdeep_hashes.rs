// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Compare SSDEEP hashes operation.
 * -----------------------------------------------------------------------------
 */

use fuzzyhash::FuzzyHash;

use super::{Failure, Param};

struct CompareSSDEEPHashes;

impl CompareSSDEEPHashes {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);

        let delim_name = args.first().and_then(|a| a.as_str()).unwrap_or("Line feed");
        let delim = match delim_name {
            "Space" => " ",
            "Comma" => ",",
            "Semi-colon" => ";",
            "Colon" => ":",
            "Line feed" => "\n",
            "CRLF" => "\r\n",
            _ => "\n",
        };

        let samples: Vec<&str> = input_str.split(delim).collect();
        if samples.len() != 2 {
            return Err(Failure::InvalidInput(
                "Incorrect number of samples.".to_string(),
            ));
        }

        let similarity = FuzzyHash::compare(samples[0].trim(), samples[1].trim())
            .map_err(|e| Failure::InvalidInput(format!("SSDEEP compare error: {}", e)))?;

        Ok(similarity.to_string().into_bytes())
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
        super::apply("compare_ssdeep_hashes", self, data, max, |input, args| {
            CompareSSDEEPHashes.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("compare_ssdeep_hashes",3800,super::Text,super::Text).with_metadata(info!("analysis","Compares two SSDEEP fuzzy hashes to determine the similarity between them on a scale of 0 to 100.",["分析"],"3:Hn:Hn\n3:Hn:Hn","text"))}
