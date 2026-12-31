// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bcrypt operation.
 * -----------------------------------------------------------------------------
 */

use bcrypt::{DEFAULT_COST, hash};

use super::{Failure, Param};

/// Bcrypt operation
///
/// bcrypt is a password hashing function designed by Niels Provos and David Mazires,
/// based on the Blowfish cipher, and presented at USENIX in 1999. Besides incorporating
/// a salt to protect against rainbow table attacks, bcrypt is an adaptive function:
/// over time, the iteration count (rounds) can be increased to make it slower.
struct Bcrypt;

impl Bcrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let rounds = args
            .first()
            .and_then(|a| a.as_f64())
            .map(|r| r as u32)
            .unwrap_or(DEFAULT_COST);

        // Validate rounds (must be between 4 and 31)
        if !(4..=31).contains(&rounds) {
            return Err(Failure::InvalidArgument {
                name: "Rounds".to_string(),
                reason: "Rounds must be between 4 and 31".to_string(),
            });
        }

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        let hashed =
            hash(input_str, rounds).map_err(|e| Failure::ProcessingError(e.to_string()))?;

        Ok(hashed.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 4, max = 14))]
    rounds: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { rounds: 10 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(4..=14).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 4..14"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bcrypt", self, data, max, |input, args| {
            Bcrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bcrypt",4300,super::Bytes,super::Text).with_metadata(info!("hash","Apply Bcrypt to local input.",["校验"],"ABC","text")).variable_output().with_sample_args("{\"rounds\":4}")}
