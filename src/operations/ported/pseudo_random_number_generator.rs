// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Pseudo-Random Number Generator operation.
 * -----------------------------------------------------------------------------
 */

use num_bigint::BigUint;
use rand::RngCore;

use super::{Failure, Param};

/// Pseudo-Random Number Generator operation
struct PseudoRandomNumberGenerator;

impl PseudoRandomNumberGenerator {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let num_bytes = args.first().and_then(|a| a.as_usize()).unwrap_or(32);
        let output_as = args.get(1).and_then(|a| a.as_str()).unwrap_or("Hex");

        let mut bytes = vec![0u8; num_bytes];
        rand::thread_rng().fill_bytes(&mut bytes);

        format_bytes(bytes, output_as)
    }
}

fn format_bytes(bytes: Vec<u8>, output_as: &str) -> Result<Vec<u8>, Failure> {
    match output_as {
        "Hex" => Ok(hex::encode(bytes).into_bytes()),
        "Integer" => Ok(BigUint::from_bytes_le(&bytes).to_string().into_bytes()),
        "Byte array" => {
            serde_json::to_vec(&bytes).map_err(|e| Failure::ProcessingError(e.to_string()))
        }
        "Raw" => Ok(bytes),
        _ => Err(Failure::InvalidArgument {
            name: "Output as".into(),
            reason: format!("unsupported random-number output format {output_as:?}"),
        }),
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputAsChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Integer")]
    V1,
    #[serde(rename = "Byte array")]
    V2,
    #[serde(rename = "Raw")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 1, max = 4096))]
    number_of_bytes: i64,
    output_as: OutputAsChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            number_of_bytes: 32,
            output_as: OutputAsChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=4096).contains(&self.number_of_bytes) {
            return Err(super::invalid("number_of_bytes outside 1..4096"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "pseudo_random_number_generator",
            self,
            data,
            max,
            |input, args| PseudoRandomNumberGenerator.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pseudo_random_number_generator",4280,super::Bytes,super::Bytes).with_metadata(info!("generate","A cryptographically-secure pseudo-random number generator (PRNG). This operation uses a cryptographically secure RNG.",["生成"],"ABC","text")).variable_output().with_sample_args("{}")}
