// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Argon2 compare operation.
 * -----------------------------------------------------------------------------
 */

use argon2::PasswordVerifier;

use super::{Failure, Param};

/// Argon2 compare operation
///
/// Tests whether the input matches the given Argon2 hash.
struct Argon2Compare;

impl Argon2Compare {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let encoded_hash = args.first().and_then(|a| a.as_str()).unwrap_or("");

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        let bad = || Failure::InvalidInput("Invalid or excessive Argon2 parameters".into());
        let parsed_hash =
            argon2::password_hash::PasswordHash::new(encoded_hash).map_err(|_| bad())?;
        if !matches!(
            parsed_hash.algorithm.as_str(),
            "argon2i" | "argon2d" | "argon2id"
        ) || parsed_hash.salt.is_none()
            || parsed_hash.hash.is_none()
        {
            return Err(bad());
        }
        for (name, max) in [("m", 65536), ("t", 10), ("p", 8)] {
            if !matches!(parsed_hash.params.get_decimal(name),Some(x) if x>0 && x<=max) {
                return Err(bad());
            }
        }
        // Verify the hash
        let hasher = argon2::Argon2::default();
        match hasher.verify_password(input_str.as_bytes(), &parsed_hash) {
            Ok(_) => Ok(b"Match".to_vec()),
            Err(_) => Ok(b"No match".to_vec()),
        }
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    encoded_hash: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            encoded_hash: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("argon2_compare", self, data, max, |input, args| {
            Argon2Compare.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("argon2_compare",4730,super::Bytes,super::Text).with_metadata(info!("crypto","Verify one UTF-8 value against an Argon2 PHC string.",["互操作"],"password","text")).with_sample_args("{\"encoded_hash\":\"$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4\"}")}
