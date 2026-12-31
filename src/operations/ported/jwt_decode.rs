// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JWT Decode operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use super::{Failure, Param};

/// JWT Decode operation
///
/// Decodes a JSON Web Token without verifying the signature.
struct JWTDecode;

impl JWTDecode {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let token = String::from_utf8_lossy(&input).trim().to_string();

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(Failure::InvalidInput(
                "JWT must have exactly 3 parts (header.payload.signature)".to_string(),
            ));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(parts[0])
            .map_err(|e| Failure::InvalidInput(format!("Invalid JWT header: {}", e)))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| Failure::InvalidInput(format!("Invalid JWT payload: {}", e)))?;

        let header_json: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| Failure::InvalidInput(format!("Header is not valid JSON: {}", e)))?;
        let payload_json: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| Failure::InvalidInput(format!("Payload is not valid JSON: {}", e)))?;

        let output = serde_json::json!({
            "header": header_json,
            "payload": payload_json,
            "signature": parts[2]
        });

        let pretty = serde_json::to_string_pretty(&output)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        Ok(pretty.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jwt_decode", self, data, max, |input, args| {
            JWTDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jwt_decode",3830,super::Text,super::Text).with_metadata(info!("format","Read JWT contents without verifying authenticity.",["格式"],"eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.AA","text"))}
