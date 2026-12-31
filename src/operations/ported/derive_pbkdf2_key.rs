// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Derive PBKDF2 key operation.
 * -----------------------------------------------------------------------------
 */

use hmac::Hmac;
use md5::Md5;
use pbkdf2::pbkdf2;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use super::{Failure, Param};

/// Derive PBKDF2 key operation
struct DerivePBKDF2Key;

impl DerivePBKDF2Key {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let passphrase = self.parse_arg_bytes(args.first())?;
        let key_size_bits = args.get(1).and_then(|v| v.as_usize()).unwrap_or(128);
        let iterations = args.get(2).and_then(|v| v.as_usize()).unwrap_or(1);
        let hash_func = args.get(3).and_then(|v| v.as_str()).unwrap_or("SHA256");
        let salt = self.parse_arg_bytes(args.get(4))?;

        if salt.is_empty() || passphrase.is_empty() || !key_size_bits.is_multiple_of(8) {
            return Err(Failure::InvalidInput(
                "Provide a passphrase, salt and byte-aligned key size".into(),
            ));
        }

        let key_size_bytes = key_size_bits / 8;
        let mut derived_key = vec![0u8; key_size_bytes];

        match hash_func {
            "SHA1" => pbkdf2::<Hmac<Sha1>>(&passphrase, &salt, iterations as u32, &mut derived_key)
                .map_err(|e| Failure::ProcessingError(e.to_string()))?,
            "SHA256" => {
                pbkdf2::<Hmac<Sha256>>(&passphrase, &salt, iterations as u32, &mut derived_key)
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?
            }
            "SHA384" => {
                pbkdf2::<Hmac<Sha384>>(&passphrase, &salt, iterations as u32, &mut derived_key)
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?
            }
            "SHA512" => {
                pbkdf2::<Hmac<Sha512>>(&passphrase, &salt, iterations as u32, &mut derived_key)
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?
            }
            "MD5" => pbkdf2::<Hmac<Md5>>(&passphrase, &salt, iterations as u32, &mut derived_key)
                .map_err(|e| Failure::ProcessingError(e.to_string()))?,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Hashing function".to_string(),
                    reason: format!("Unsupported hashing function: {}", hash_func),
                });
            }
        }

        Ok(hex::encode(derived_key).into_bytes())
    }
}

impl DerivePBKDF2Key {
    fn parse_arg_bytes(&self, arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum HashingFunctionChoice {
    #[serde(rename = "MD5")]
    V0,
    #[serde(rename = "SHA1")]
    V1,
    #[serde(rename = "SHA256")]
    V2,
    #[serde(rename = "SHA384")]
    V3,
    #[serde(rename = "SHA512")]
    V4,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    passphrase: String,
    #[schemars(range(min = 8, max = 4096))]
    key_size: i64,
    #[schemars(range(min = 1, max = 1000000))]
    iterations: i64,
    hashing_function: HashingFunctionChoice,
    salt: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            passphrase: "".into(),
            key_size: 128,
            iterations: 1,
            hashing_function: HashingFunctionChoice::V2,
            salt: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(8..=4096).contains(&self.key_size) {
            return Err(super::invalid("key_size outside 8..4096"));
        }
        if !(1..=1000000).contains(&self.iterations) {
            return Err(super::invalid("iterations outside 1..1000000"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("derive_pbkdf2_key", self, data, max, |input, args| {
            DerivePBKDF2Key.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("derive_pbkdf2_key",4060,super::Bytes,super::Text).with_metadata(info!("crypto","Apply Derive PBKDF2 key to local input.",["互操作"],"ABC","text")).with_sample_args("{\"passphrase\":\"password\",\"salt\":\"12345678\"}")}
