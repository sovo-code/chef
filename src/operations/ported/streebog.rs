// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Streebog operation.
 * -----------------------------------------------------------------------------
 */

use sha2::Digest;
use streebog::{Streebog256, Streebog512};

use super::{Failure, Param};

/// Streebog operation
///
/// Streebog is a cryptographic hash function defined in the Russian national standard GOST R 34.11-2012
struct Streebog;

impl Streebog {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let digest_length = args.first().and_then(|a| a.as_str()).unwrap_or("256");

        let result = match digest_length {
            "256" => hex::encode(Streebog256::digest(&input)),
            "512" => hex::encode(Streebog512::digest(&input)),
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Digest length".to_string(),
                    reason: "Invalid digest length for Streebog. Must be 256 or 512.".to_string(),
                });
            }
        };

        Ok(result.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum DigestLengthChoice {
    #[serde(rename = "256")]
    V0,
    #[serde(rename = "512")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    digest_length: DigestLengthChoice,
    uppercase: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            digest_length: DigestLengthChoice::V0,
            uppercase: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        let mut result = super::apply("streebog", self, data, max, |input, args| {
            Streebog.transform(input, args)
        })?;
        if self.uppercase {
            result.make_ascii_uppercase()
        }
        Ok(result)
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("streebog",3540,super::Bytes,super::Text).with_metadata(info!("hash","Apply Streebog to local input.",["校验"],"ABC","text"))}
