// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Flask Session Sign operation.
 * -----------------------------------------------------------------------------
 */

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

use super::{Failure, Param};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

/// Flask Session Sign operation
///
/// Signs a JSON payload to produce a Flask session cookie (itsdangerous HMAC).
/// itsdangerous signing algorithm:
///   derived_key = HMAC_algo(secret_key, salt)
///   signature   = HMAC_algo(derived_key, payload_b64url + "." + timestamp_b64url)
struct FlaskSessionSign;

impl FlaskSessionSign {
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

        // Parse JSON input
        let input_str =
            String::from_utf8(input).map_err(|error| Failure::InvalidInput(error.to_string()))?;
        // CyberChef receives JSON and serialises it compactly before signing.
        let value: serde_json::Value = serde_json::from_str(input_str.trim())
            .map_err(|e| Failure::InvalidInput(format!("Input is not valid JSON: {}", e)))?;
        let input_str = serde_json::to_string(&value)
            .map_err(|error| Failure::ProcessingError(error.to_string()))?;

        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;
        // Upstream uses Math.ceil(Date.now()/1000), not a truncating floor.
        let now = elapsed.as_secs() + u64::from(elapsed.subsec_nanos() != 0);
        sign_session_at(
            &input_str,
            &key,
            salt,
            &algorithm,
            u32::try_from(now)
                .map_err(|_| Failure::ProcessingError("Timestamp overflow".into()))?,
        )
    }
}

fn sign_session_at(
    compact_json: &str,
    key: &[u8],
    salt: &str,
    algorithm: &str,
    timestamp: u32,
) -> Result<Vec<u8>, Failure> {
    let payload_b64 = STANDARD.encode(compact_json.as_bytes());
    let payload = b64_to_urlsafe_nopad(&payload_b64);

    // Build timestamp as an unsigned big-endian 32-bit integer.
    let now = timestamp;
    let ts_bytes = now.to_be_bytes();
    let ts_b64 = STANDARD.encode(ts_bytes);
    let time = b64_to_urlsafe_nopad(&ts_b64);

    // Data to sign: "payload.timestamp"
    let data = format!("{}.{}", payload, time);

    let sig_bytes = match algorithm {
        "sha256" => sign_itsdangerous_sha256(key, salt.as_bytes(), data.as_bytes())?,
        "sha1" => sign_itsdangerous_sha1(key, salt.as_bytes(), data.as_bytes())?,
        _ => {
            return Err(Failure::InvalidArgument {
                name: "Algorithm".into(),
                reason: format!("expected sha1 or sha256, got {algorithm:?}"),
            });
        }
    };

    let sig_b64 = STANDARD.encode(&sig_bytes);
    let sig = b64_to_urlsafe_nopad(&sig_b64);

    let token = format!("{}.{}.{}", payload, time, sig);
    Ok(token.into_bytes())
}

/// Convert standard base64 to url-safe base64 with no padding
pub(crate) fn b64_to_urlsafe_nopad(s: &str) -> String {
    s.replace('+', "-").replace('/', "_").replace('=', "")
}

/// itsdangerous SHA1 signing:
///   derived = HMAC-SHA1(key, salt)
///   sig     = HMAC-SHA1(derived, data)
pub(crate) fn sign_itsdangerous_sha1(
    key: &[u8],
    salt: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, Failure> {
    let mut mac = HmacSha1::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("HMAC init error: {}", e)))?;
    mac.update(salt);
    let derived = mac.finalize().into_bytes();

    let mut mac2 = HmacSha1::new_from_slice(&derived)
        .map_err(|e| Failure::ProcessingError(format!("HMAC init error: {}", e)))?;
    mac2.update(data);
    Ok(mac2.finalize().into_bytes().to_vec())
}

/// itsdangerous SHA256 signing:
///   derived = HMAC-SHA256(key, salt)
///   sig     = HMAC-SHA256(derived, data)
pub(crate) fn sign_itsdangerous_sha256(
    key: &[u8],
    salt: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, Failure> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("HMAC init error: {}", e)))?;
    mac.update(salt);
    let derived = mac.finalize().into_bytes();

    let mut mac2 = HmacSha256::new_from_slice(&derived)
        .map_err(|e| Failure::ProcessingError(format!("HMAC init error: {}", e)))?;
    mac2.update(data);
    Ok(mac2.finalize().into_bytes().to_vec())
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
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            salt: "cookie-session".into(),
            algorithm: AlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("flask_session_sign", self, data, max, |input, args| {
            FlaskSessionSign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("flask_session_sign",4780,super::Bytes,super::Text).with_metadata(info!("crypto","Sign JSON for a local Flask application using its secret.",["互操作"],"{\"test\":1}","text")).with_sample_args("{\"key\":\"local-test-only\",\"algorithm\":\"sha256\"}").variable_output()}
