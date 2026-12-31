// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Argon2 operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Argon2 operation
///
/// Argon2 is a key derivation function that was selected as the winner of the
/// Password Hashing Competition in July 2015. It was designed by Alex Biryukov,
/// Daniel Dinu, and Dmitry Khovratovich from the University of Luxembourg.
struct Argon2;

impl Argon2 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let salt = args.first().and_then(|a| a.as_str()).unwrap_or("somesalt");
        let iterations = args.get(1).and_then(|a| a.as_i64()).unwrap_or(3) as u32;
        let memory = args.get(2).and_then(|a| a.as_i64()).unwrap_or(4096) as u32;
        let parallelism = args.get(3).and_then(|a| a.as_i64()).unwrap_or(1) as u32;
        let hash_len = args.get(4).and_then(|a| a.as_i64()).unwrap_or(32) as usize;
        let argon_type = args.get(5).and_then(|a| a.as_str()).unwrap_or("Argon2i");
        let output_format = args
            .get(6)
            .and_then(|a| a.as_str())
            .unwrap_or("Encoded hash");

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        // Map Argon2 type
        let alg = match argon_type {
            "Argon2d" => argon2::Algorithm::Argon2d,
            "Argon2id" => argon2::Algorithm::Argon2id,
            _ => argon2::Algorithm::Argon2i,
        };

        let version = argon2::Version::V0x13; // v1.3 (latest)
        let params = argon2::Params::new(memory, iterations, parallelism, Some(hash_len))
            .map_err(|e| Failure::InvalidInput(format!("Invalid params: {}", e)))?;

        let hasher = argon2::Argon2::new(alg, version, params);

        // Hash the password
        let salt_bytes = salt.as_bytes();
        let mut hash = [0u8; 128]; // Max hash length
        let hash_len_actual = hash_len.min(hash.len());

        hasher
            .hash_password_into(
                input_str.as_bytes(),
                salt_bytes,
                &mut hash[..hash_len_actual],
            )
            .map_err(|e| Failure::InvalidInput(format!("Hashing error: {}", e)))?;

        let output = match output_format {
            "Hex hash" => hex::encode(&hash[..hash_len_actual]),
            "Raw hash" => return Ok(hash[..hash_len_actual].to_vec()),
            _ => {
                // Build PHC string manually
                // Format: $argon2<type>$v=<version>$m=<mem>,t=<iter>,p=<par>$<salt>$<hash>
                let salt_b64 = data_encoding::BASE64_NOPAD.encode(salt_bytes);
                let hash_b64 = data_encoding::BASE64_NOPAD.encode(&hash[..hash_len_actual]);

                let alg_str = match alg {
                    argon2::Algorithm::Argon2i => "i",
                    argon2::Algorithm::Argon2d => "d",
                    argon2::Algorithm::Argon2id => "id",
                };

                format!(
                    "$argon2{}$v={:02}$m={},t={},p={}${}${}",
                    alg_str, version as u8, memory, iterations, parallelism, salt_b64, hash_b64
                )
            }
        };

        Ok(output.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum VariantChoice {
    #[serde(rename = "Argon2i")]
    V0,
    #[serde(rename = "Argon2d")]
    V1,
    #[serde(rename = "Argon2id")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "Encoded hash")]
    V0,
    #[serde(rename = "Hex hash")]
    V1,
    #[serde(rename = "Raw hash")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    salt: String,
    #[schemars(range(min = 1, max = 10))]
    iterations: i64,
    #[schemars(range(min = 8, max = 65536))]
    memory_kib: i64,
    #[schemars(range(min = 1, max = 8))]
    parallelism: i64,
    #[schemars(range(min = 4, max = 128))]
    hash_length_bytes: i64,
    variant: VariantChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            salt: "".into(),
            iterations: 3,
            memory_kib: 4096,
            parallelism: 1,
            hash_length_bytes: 32,
            variant: VariantChoice::V0,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=10).contains(&self.iterations) {
            return Err(super::invalid("iterations outside 1..10"));
        }
        if !(8..=65536).contains(&self.memory_kib) {
            return Err(super::invalid("memory_kib outside 8..65536"));
        }
        if !(1..=8).contains(&self.parallelism) {
            return Err(super::invalid("parallelism outside 1..8"));
        }
        if !(4..=128).contains(&self.hash_length_bytes) {
            return Err(super::invalid("hash_length_bytes outside 4..128"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("argon2", self, data, max, |input, args| {
            Argon2.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("argon2",4150,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply Argon2 to local input.",["互操作"],"ABC","text")).with_sample_args("{\"salt\":\"somesalt\"}")}
