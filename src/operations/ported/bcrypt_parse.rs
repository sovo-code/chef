// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bcrypt parse operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Bcrypt parse operation
///
/// Parses a bcrypt hash to determine the number of rounds used, the salt, and the password hash.
struct BcryptParse;

impl BcryptParse {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        // Bcrypt hash format: $2a$rounds$salt+hash
        // Example: $2a$10$somesalt1234567890abcdef1234567890abcdef1234567890ab

        let hash = input_str.trim();
        if !hash.starts_with('$') {
            return Err(Failure::InvalidInput(
                "Invalid bcrypt hash format".to_string(),
            ));
        }

        // Parse the hash parts
        let parts: Vec<&str> = hash.split('$').collect();
        if parts.len() < 4 {
            return Err(Failure::InvalidInput(
                "Invalid bcrypt hash format".to_string(),
            ));
        }

        // parts[1] = version (2a, 2b, 2y)
        // parts[2] = rounds
        // parts[3] = salt + hash (combined)

        let version = parts[1];
        let rounds_str = parts[2];
        let salt_and_hash = parts[3];

        // Extract salt (first 22 characters after $2a$rounds$)
        let salt = salt_and_hash.chars().take(22).collect::<String>();

        // Extract hash (remaining characters)
        let password_hash = salt_and_hash.chars().skip(22).collect::<String>();

        let output = format!(
            "Version: {}\nRounds: {}\nSalt: ${}\nPassword hash: ${}\nFull hash: {}",
            version, rounds_str, salt, password_hash, hash
        );

        Ok(output.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bcrypt_parse", self, data, max, |input, args| {
            BcryptParse.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bcrypt_parse",4160,super::Bytes,super::Text).with_metadata(info!("crypto","Parses a bcrypt hash to determine the number of rounds used, the salt, and the password hash.",["互操作"],"$2b$10$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","text")).with_sample_args("{}")}
