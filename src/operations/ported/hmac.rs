// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the HMAC operation.
 * -----------------------------------------------------------------------------
 */

use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use super::{Failure, Param};

/// HMAC operation
struct HmacTransform;

impl HmacTransform {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let hash_func = args.get(1).and_then(|a| a.as_str()).unwrap_or("SHA-256");
        let output_encoding = args.get(2).and_then(|a| a.as_str()).unwrap_or("Hex");

        // The Key argument is declared as ArgKind::Bytes, so callers that pass
        // a `hex:` or `base64:` value reach this operation as Param::Bytes.
        // Reading it with `as_str()` returned None for exactly those callers
        // and silently fell back to an empty key, producing an authentication
        // code keyed with nothing. Use the shared conversion so every frontend
        // gets identical key bytes.
        let key_bytes = match args.first() {
            Some(argument) => super::key_bytes(argument).map_err(|error| match error {
                Failure::InvalidArgument { reason, .. } => Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason,
                },
                other => other,
            })?,
            None => Vec::new(),
        };

        let digest = compute_hmac(&key_bytes, hash_func, &input)?;

        let result = match output_encoding {
            "Hex" => hex::encode(&digest),
            "Base64" => data_encoding::BASE64.encode(&digest),
            _ => {
                return Err(Failure::InvalidInput(format!(
                    "Unsupported output encoding: {}",
                    output_encoding
                )));
            }
        };

        Ok(result.into_bytes())
    }
}

fn compute_hmac(key: &[u8], hash_func: &str, input: &[u8]) -> Result<Vec<u8>, Failure> {
    let hash_name = hash_func.to_uppercase().replace("-", "").replace("_", "");

    match hash_name.as_str() {
        "MD5" => {
            let mut mac =
                Hmac::<Md5>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for MD5: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA1" => {
            let mut mac =
                Hmac::<Sha1>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for SHA-1: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA224" => {
            let mut mac =
                Hmac::<Sha224>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for SHA-224: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA256" => {
            let mut mac =
                Hmac::<Sha256>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for SHA-256: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA384" => {
            let mut mac =
                Hmac::<Sha384>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for SHA-384: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        "SHA512" => {
            let mut mac =
                Hmac::<Sha512>::new_from_slice(key).map_err(|e| Failure::InvalidArgument {
                    name: "Key".to_string(),
                    reason: format!("Invalid key for SHA-512: {}", e),
                })?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        _ => Err(Failure::InvalidArgument {
            name: "Hashing function".to_string(),
            reason: format!(
                "Unsupported hash function: {}. Supported: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512",
                hash_func
            ),
        }),
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum HashingFunctionChoice {
    #[serde(rename = "MD5")]
    V0,
    #[serde(rename = "SHA-1")]
    V1,
    #[serde(rename = "SHA-256")]
    V2,
    #[serde(rename = "SHA-384")]
    V3,
    #[serde(rename = "SHA-512")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputEncodingChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Base64")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    hashing_function: HashingFunctionChoice,
    output_encoding: OutputEncodingChoice,
    uppercase: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            hashing_function: HashingFunctionChoice::V2,
            output_encoding: OutputEncodingChoice::V0,
            uppercase: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        let mut result = super::apply("hmac", self, data, max, |input, args| {
            HmacTransform.transform(input, args)
        })?;
        if self.uppercase && matches!(self.output_encoding, OutputEncodingChoice::V0) {
            result.make_ascii_uppercase()
        }
        Ok(result)
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("hmac",3530,super::Bytes,super::Text).with_metadata(info!("hash","Keyed-Hash Message Authentication Codes (HMAC) are a mechanism for message authentication using cryptographic hash functions.",["校验"],"ABC","text"))}
