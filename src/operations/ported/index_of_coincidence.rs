// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Index of Coincidence operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Index of Coincidence operation
///
/// Index of Coincidence (IC) is the probability of two randomly selected
/// characters being the same.
struct IndexOfCoincidence;

impl IndexOfCoincidence {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let text: String = input_str
            .chars()
            .filter(|c| c.is_ascii_alphabetic())
            .map(|c| c.to_ascii_lowercase())
            .collect();

        let mut frequencies = [0u32; 26];
        let _alphabet: Vec<char> = ('a'..='z').collect();

        for c in text.chars() {
            let idx = (c as u8 - b'a') as usize;
            frequencies[idx] += 1;
        }

        let mut coincidence = 0.0;
        let mut density = 0.0;

        for &count in &frequencies {
            coincidence += (count as f64) * ((count as f64) - 1.0);
            density += count as f64;
        }

        // Ensure that we don't divide by 0
        if density < 2.0 {
            density = 2.0;
        }

        let result = coincidence / (density * (density - 1.0));

        // See `chi_square.rs`: `output_type()` is `Number`, so the result must
        // be decimal text. `to_le_bytes()` wrote raw IEEE-754 bytes and the
        // runtime rejected every run against the declared output contract.
        Ok(result.to_string().into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("index_of_coincidence", self, data, max, |input, args| {
            IndexOfCoincidence.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("index_of_coincidence",3140,super::Text,super::Text).with_metadata(info!("analysis","Index of Coincidence (IC) is the probability of two randomly selected characters being the same.",["分析"],"AABA","text"))}
