// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Derive EVP key operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Derive EVP key operation
///
/// This operation performs a password-based key derivation function (PBKDF) used extensively in OpenSSL.
/// In many applications of cryptography, user security is ultimately dependent on a password, and because
/// a password usually can't be used directly as a cryptographic key, some processing is required.
///
/// A salt provides a large set of keys for any given password, and an iteration count increases the cost
/// of producing keys from a password, thereby also increasing the difficulty of attack.
///
/// Supply an explicit salt for reproducible output.
struct DeriveEvpKey;

impl DeriveEvpKey {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let passphrase = Self::parse_arg_bytes(args.first())?;

        let key_size_bits = args.get(1).and_then(Param::as_usize).unwrap_or_default();

        let iterations = args
            .get(2)
            .and_then(Param::as_usize)
            .unwrap_or_default()
            .max(1);

        let hasher = args.get(3).and_then(|a| a.as_str()).unwrap_or("MD5");

        let salt = Self::parse_arg_bytes(args.get(4))?;
        if salt.is_empty() || passphrase.is_empty() || !key_size_bits.is_multiple_of(8) {
            return Err(Failure::InvalidInput(
                "Provide a passphrase, salt and byte-aligned key size".into(),
            ));
        }

        let key_len = key_size_bits / 8;

        let derived_key = match hasher {
            "SHA1" => Self::derive_evp::<sha1::Sha1>(&passphrase, &salt, key_len, iterations),
            "SHA256" => Self::derive_evp::<sha2::Sha256>(&passphrase, &salt, key_len, iterations),
            "SHA384" => Self::derive_evp::<sha2::Sha384>(&passphrase, &salt, key_len, iterations),
            "SHA512" => Self::derive_evp::<sha2::Sha512>(&passphrase, &salt, key_len, iterations),
            "MD5" => Self::derive_evp::<md5::Md5>(&passphrase, &salt, key_len, iterations),
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Hashing function".to_string(),
                    reason: format!("Unsupported hashing function: {}", hasher),
                });
            }
        };

        Ok(hex::encode(derived_key).into_bytes())
    }
}

impl DeriveEvpKey {
    /// Parse an Param as bytes (supports Hex and UTF8)
    fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn derive_evp<D: sha2::Digest>(
        passphrase: &[u8],
        salt: &[u8],
        key_len: usize,
        iterations: usize,
    ) -> Vec<u8> {
        let mut derived_key = Vec::new();
        let mut block = Vec::new();

        while derived_key.len() < key_len {
            let mut hasher = D::new();
            hasher.update(&block);
            hasher.update(passphrase);
            if !salt.is_empty() {
                hasher.update(salt);
            }
            block = hasher.finalize().to_vec();

            for _ in 1..iterations {
                let mut hasher = D::new();
                hasher.update(&block);
                block = hasher.finalize().to_vec();
            }

            derived_key.extend_from_slice(&block);
        }

        derived_key.truncate(key_len);
        derived_key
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
            hashing_function: HashingFunctionChoice::V0,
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
        super::apply("derive_evp_key", self, data, max, |input, args| {
            DeriveEvpKey.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("derive_evp_key",4080,super::Bytes,super::Text).with_metadata(info!("crypto","Apply Derive EVP key to local input.",["互操作"],"ABC","text")).with_sample_args("{\"passphrase\":\"password\",\"salt\":\"12345678\"}")}
