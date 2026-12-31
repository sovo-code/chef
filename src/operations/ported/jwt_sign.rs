// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JWT Sign operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};

use super::{Failure, Param};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

/// JWT Sign operation
///
/// Signs a JSON object as a JSON Web Token using a provided secret key.
/// Supports HS256, HS384, HS512 algorithms.
struct JWTSign;

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

impl JWTSign {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = args.first().and_then(|a| a.as_str()).unwrap_or_default();
        let requested = args.get(1).and_then(Param::as_str).unwrap_or("HS256");
        if key.len()
            < match requested {
                "HS256" => 32,
                "HS384" => 48,
                _ => 64,
            }
        {
            return Err(Failure::InvalidInput(
                "HMAC secret must be at least the digest length".into(),
            ));
        }
        let algorithm = args.get(1).and_then(|a| a.as_str()).unwrap_or("HS256");

        // Validate input is JSON
        let _payload: serde_json::Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Input is not valid JSON: {}", e)))?;

        let (alg_name, alg_upper) = match algorithm.to_uppercase().as_str() {
            "HS256" => ("HS256", "HS256"),
            "HS384" => ("HS384", "HS384"),
            "HS512" => ("HS512", "HS512"),

            other => {
                return Err(Failure::InvalidArgument {
                    name: "Signing algorithm".to_string(),
                    reason: format!(
                        "Unsupported algorithm: {}. Supported: HS256, HS384, HS512",
                        other
                    ),
                });
            }
        };

        let header = serde_json::json!({"alg": alg_upper, "typ": "JWT"});
        let header_b64 = b64url(
            serde_json::to_string(&header)
                .map_err(|e| Failure::ProcessingError(e.to_string()))?
                .as_bytes(),
        );

        // Compact payload (strip whitespace)
        let payload_str = serde_json::to_string(&_payload)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;
        let payload_b64 = b64url(payload_str.as_bytes());

        let signing_input = format!("{}.{}", header_b64, payload_b64);

        let signature_b64 = match alg_name {
            "HS256" => {
                let mut mac = HmacSha256::new_from_slice(key.as_bytes())
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?;
                mac.update(signing_input.as_bytes());
                b64url(&mac.finalize().into_bytes())
            }
            "HS384" => {
                let mut mac = HmacSha384::new_from_slice(key.as_bytes())
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?;
                mac.update(signing_input.as_bytes());
                b64url(&mac.finalize().into_bytes())
            }
            "HS512" => {
                let mut mac = HmacSha512::new_from_slice(key.as_bytes())
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?;
                mac.update(signing_input.as_bytes());
                b64url(&mac.finalize().into_bytes())
            }

            _ => unreachable!(),
        };

        let token = format!("{}.{}", signing_input, signature_b64);
        Ok(token.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum SigningAlgorithmChoice {
    #[serde(rename = "HS256")]
    V0,
    #[serde(rename = "HS384")]
    V1,
    #[serde(rename = "HS512")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    private_secret_key: String,
    signing_algorithm: SigningAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            private_secret_key: "".into(),
            signing_algorithm: SigningAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jwt_sign", self, data, max, |input, args| {
            JWTSign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jwt_sign",4370,super::Bytes,super::Text).with_metadata(info!("crypto","Sign a JSON payload with an explicit HMAC secret.",["互操作"],"{\"a\":1}","text")).with_sample_args("{\"private_secret_key\":\"0123456789abcdef0123456789abcdef\"}")}
