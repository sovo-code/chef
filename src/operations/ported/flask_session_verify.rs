// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Flask Session Verify operation.
 * -----------------------------------------------------------------------------
 */

use super::{
    Failure, Param,
    flask_session_sign::{sign_itsdangerous_sha1, sign_itsdangerous_sha256},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
struct FlaskSessionVerify;
impl FlaskSessionVerify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("")
            .as_bytes()
            .to_vec();

        if key.is_empty() {
            return Err(Failure::InvalidInput("Secret key required".to_string()));
        }

        let salt = args
            .get(1)
            .and_then(|a| a.as_str())
            .unwrap_or("cookie-session");
        let salt = if salt.is_empty() {
            "cookie-session"
        } else {
            salt
        };

        let algorithm = args
            .get(2)
            .and_then(|a| a.as_str())
            .unwrap_or("sha1")
            .to_ascii_lowercase();

        let view_timestamp = args.get(3).and_then(|a| a.as_bool()).unwrap_or(true);

        let token = std::str::from_utf8(&input)
            .map_err(|_| Failure::InvalidInput("Invalid token".into()))?
            .trim();
        let (data, sig) = token
            .rsplit_once('.')
            .ok_or_else(|| Failure::InvalidInput("Missing signature".into()))?;
        let supplied = URL_SAFE_NO_PAD
            .decode(sig)
            .map_err(|_| Failure::InvalidInput("Invalid signature".into()))?;
        // Compute expected signature
        let expected_sig_bytes = match algorithm.as_str() {
            "sha256" => sign_itsdangerous_sha256(&key, salt.as_bytes(), data.as_bytes())?,
            _ => sign_itsdangerous_sha1(&key, salt.as_bytes(), data.as_bytes())?,
        };
        if !bool::from(expected_sig_bytes.ct_eq(&supplied)) {
            return Err(Failure::InvalidInput("Invalid signature".into()));
        }
        let (decoded, timestamp) = super::flask_session_decode::decode(&input)?;
        let output = if view_timestamp {
            serde_json::json!({
                "valid": true,
                "payload": decoded,
                "timestamp": timestamp
            })
        } else {
            serde_json::json!({
                "valid": true,
                "payload": decoded
            })
        };

        let pretty = serde_json::to_string_pretty(&output)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        Ok(pretty.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum AlgorithmChoice {
    #[serde(rename = "sha1")]
    V0,
    #[serde(rename = "sha256")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    salt: String,
    algorithm: AlgorithmChoice,
    view_timestamp: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            salt: "cookie-session".into(),
            algorithm: AlgorithmChoice::V0,
            view_timestamp: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("flask_session_verify", self, data, max, |input, args| {
            FlaskSessionVerify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("flask_session_verify",4790,super::Bytes,super::Text).with_metadata(info!("crypto","Authenticate a Flask session and return its JSON payload.",["互操作"],"eyJ0ZXN0IjoxfQ.ZVPxAA.KYs997C4Mi1hAY9zsUtQ4IQy3YSYE2ZyLHoNCgHHa2I","text")).with_sample_args("{\"key\":\"local-test-only\",\"algorithm\":\"sha256\"}")}
