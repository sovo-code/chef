// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bcrypt compare operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Bcrypt compare operation
///
/// Tests whether the input matches the given bcrypt hash.
struct BcryptCompare;

impl BcryptCompare {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let hash =
            args.first()
                .and_then(|a| a.as_str())
                .ok_or_else(|| Failure::InvalidArgument {
                    name: "Hash".to_string(),
                    reason: "Hash argument is required".to_string(),
                })?;

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        // Verify the hash is valid bcrypt format
        let is_valid_hash = hash.starts_with("$2")
            && hash.len() == 60
            && input_str.len() <= 72
            && matches!(
                hash.get(4..6).and_then(|s| s.parse::<u8>().ok()),
                Some(4..=14)
            );
        if !is_valid_hash {
            return Err(Failure::InvalidArgument {
                name: "Hash".to_string(),
                reason: "Invalid bcrypt hash format".to_string(),
            });
        }

        // Use bcrypt crate to verify hash
        let match_result = bcrypt::verify(&input_str, hash)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        if match_result {
            Ok(b"Match".to_vec())
        } else {
            Ok("No match".as_bytes().to_vec())
        }
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    hash: String,
}
impl Default for Params {
    fn default() -> Self {
        Self { hash: "".into() }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bcrypt_compare", self, data, max, |input, args| {
            BcryptCompare.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bcrypt_compare",4740,super::Bytes,super::Text).with_metadata(info!("crypto","Verify one UTF-8 value against a bcrypt hash.",["互操作"],"password","text")).with_sample_args("{\"hash\":\"$2a$04$UuTkLRZZ6QofpDOlMz32MuuxEHA43WOemOYHPz6.SjsVsyO1tDU96\"}")}
