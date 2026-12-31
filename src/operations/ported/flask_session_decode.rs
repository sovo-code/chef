// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Flask Session Decode operation.
 * -----------------------------------------------------------------------------
 */

use base64::Engine;

use super::{Failure, Param};

/// Flask Session Decode operation
///
/// Decodes the payload of a Flask session cookie (itsdangerous) into JSON.
/// Format: base64url(payload) . base64url(timestamp_be32) . base64url(hmac_signature)
/// No key is needed for decoding - just base64url-decode and parse the JSON payload.
struct FlaskSessionDecode;

impl FlaskSessionDecode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let view_timestamp = args.first().and_then(|a| a.as_bool()).unwrap_or(false);

        let (data, timestamp) = decode(&input)?;
        let output = if view_timestamp {
            serde_json::json!({ "payload": data, "timestamp": timestamp })
        } else {
            data
        };

        let pretty = serde_json::to_string_pretty(&output)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        Ok(pretty.into_bytes())
    }
}

/// Adds padding to a base64url string that may be missing '=' characters.
pub(super) fn decode(input: &[u8]) -> Result<(serde_json::Value, u64), Failure> {
    use std::io::Read;
    let bad = || Failure::InvalidInput("Invalid Flask session".into());
    let token = std::str::from_utf8(input).map_err(|_| bad())?.trim();
    let (signed, sig) = token.rsplit_once('.').ok_or_else(bad)?;
    if sig.is_empty() {
        return Err(bad());
    }
    let (payload, stamp) = signed.rsplit_once('.').ok_or_else(bad)?;
    let part = |raw: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| bad())
    };
    let time = part(stamp)?;
    if time.len() > 8 {
        return Err(bad());
    }
    let mut bytes = [0u8; 8];
    bytes[8 - time.len()..].copy_from_slice(&time);
    let timestamp = u64::from_be_bytes(bytes);
    let data = if let Some(z) = payload.strip_prefix('.') {
        let packed = part(z)?;
        let mut buf = Vec::new();
        flate2::read::ZlibDecoder::new(packed.as_slice())
            .take(1048577)
            .read_to_end(&mut buf)
            .map_err(|_| bad())?;
        if buf.len() > 1048576 {
            return Err(bad());
        }
        buf
    } else {
        part(payload)?
    };
    let data = serde_json::from_slice(&data).map_err(|_| bad())?;
    Ok((data, timestamp))
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Params {
    view_timestamp: bool,
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("flask_session_decode", self, data, max, |input, args| {
            FlaskSessionDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("flask_session_decode",4770,super::Bytes,super::Text).with_metadata(info!("crypto","Read Flask session JSON without authenticating it.",["互操作"],"eyJ0ZXN0IjoxfQ.ZVPxAA.KYs997C4Mi1hAY9zsUtQ4IQy3YSYE2ZyLHoNCgHHa2I","text"))}
