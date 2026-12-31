// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JWT Verify operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};

use super::{Failure, Param};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

/// JWT Verify operation
///
/// Verifies a JSON Web Token and returns the decoded payload if valid.
/// Supports HS256, HS384, HS512 algorithms.
struct JWTVerify;

impl JWTVerify {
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
        let token = String::from_utf8_lossy(&input).trim().to_string();

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(Failure::InvalidInput(
                "JWT must have exactly 3 parts (header.payload.signature)".to_string(),
            ));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|e| Failure::InvalidInput(format!("Invalid JWT header encoding: {}", e)))?;
        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| Failure::InvalidInput(format!("JWT header is not valid JSON: {}", e)))?;

        let alg = header.get("alg").and_then(serde_json::Value::as_str);
        if alg != Some(requested) || header.get("crit").is_some() || header.get("b64").is_some() {
            return Err(Failure::InvalidInput(
                "Unexpected JWT algorithm or header extension".into(),
            ));
        }
        let signature = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| Failure::InvalidInput("Invalid signature encoding".into()))?;
        let message = format!("{}.{}", parts[0], parts[1]);
        macro_rules! verify {
            ($mac:ty) => {{
                let mut mac = <$mac>::new_from_slice(key.as_bytes())
                    .map_err(|_| Failure::InvalidInput("Invalid key".into()))?;
                mac.update(message.as_bytes());
                mac.verify_slice(&signature).map_err(|_| {
                    Failure::InvalidInput("JWT signature verification failed".into())
                })?
            }};
        }
        match requested {
            "HS256" => verify!(HmacSha256),
            "HS384" => verify!(HmacSha384),
            "HS512" => verify!(HmacSha512),
            _ => return Err(Failure::InvalidInput("Unsupported HMAC".into())),
        }
        // Decode and return payload
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| Failure::InvalidInput(format!("Invalid JWT payload encoding: {}", e)))?;
        let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| Failure::InvalidInput(format!("JWT payload is not valid JSON: {}", e)))?;

        let pretty = serde_json::to_string_pretty(&payload)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;
        Ok(pretty.into_bytes())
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
    public_secret_key: String,
    signing_algorithm: SigningAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            public_secret_key: "".into(),
            signing_algorithm: SigningAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jwt_verify", self, data, max, |input, args| {
            JWTVerify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jwt_verify",4380,super::Bytes,super::Text).with_metadata(info!("crypto","Verify a JWT HMAC signature with an explicit algorithm. Does not validate claims.",["互操作"],"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJhIjoxfQ.aGbK1_nONSboObac6DmY6vyqQ9kmIV84Amg_V0YAg5I","text")).with_sample_args("{\"public_secret_key\":\"0123456789abcdef0123456789abcdef\"}")}
