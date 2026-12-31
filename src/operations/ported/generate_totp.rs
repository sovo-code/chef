// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate TOTP operation.
 * -----------------------------------------------------------------------------
 */

use std::time::{SystemTime, UNIX_EPOCH};

use totp_lite::{Sha1, totp_custom};

use super::{Failure, Param};

/// Generate TOTP operation
///
/// The Time-based One-Time Password algorithm (TOTP) computes a one-time password
/// from a shared secret key and the current time.
struct GenerateTOTP;

fn totp_at(secret: &[u8], interval: u64, digits: usize, timestamp: u64) -> String {
    totp_custom::<Sha1>(interval, digits as u32, secret, timestamp)
}

impl GenerateTOTP {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let name = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let digits = args.get(1).and_then(|v| v.as_f64()).unwrap_or(6.0) as usize;
        let t0 = args.get(2).and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let t1 = args.get(3).and_then(|v| v.as_f64()).unwrap_or(30.0) as u64;

        if !(6..=8).contains(&digits) {
            return Err(Failure::InvalidArgument {
                name: "Code length".to_string(),
                reason: "Code length must be between 6 and 8 digits".to_string(),
            });
        }
        if t1 == 0 {
            return Err(Failure::InvalidArgument {
                name: "Interval (T1)".to_string(),
                reason: "Interval must be at least one second".to_string(),
            });
        }

        let secret_str = String::from_utf8_lossy(&input)
            .trim()
            .to_uppercase()
            .replace(' ', "");

        let secret = if secret_str.is_empty() {
            return Err(Failure::InvalidInput(
                "Secret is required for TOTP generation in this implementation".to_string(),
            ));
        } else {
            match data_encoding::BASE32.decode(secret_str.as_bytes()) {
                Ok(s) => s,
                Err(_) => return Err(Failure::InvalidInput("Invalid Base32 secret".to_string())),
            }
        };

        let now = match args.get(4).and_then(Param::as_i64) {
            Some(t) if t >= 0 => t as u64,
            _ => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Failure::ProcessingError("Time went backwards".to_string()))?
                .as_secs(),
        };

        // totp_custom in this dependency expects 4 arguments: step, digits, secret, time.
        let adjusted_time = now.saturating_sub(t0);
        let password = totp_at(&secret, t1, digits, adjusted_time);

        // Simple manual URI construction as we don't have a URI library handy
        // and we want to avoid extra dependencies.
        let uri = format!(
            "otpauth://totp/{}?secret={}&algorithm=SHA1&digits={}&period={}",
            name.replace(' ', "%20"),
            secret_str,
            digits,
            t1
        );

        let output = format!("URI: {}\n\nPassword: {}", uri, password);
        Ok(output.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    name: String,
    #[schemars(range(min = 6, max = 8))]
    code_length: i64,
    #[schemars(range(min = 0, max = 2147483647))]
    epoch_offset_t0: i64,
    #[schemars(range(min = 1, max = 86400))]
    interval_t1: i64,
    #[schemars(range(min=-1,max=2147483647))]
    timestamp: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            name: "".into(),
            code_length: 6,
            epoch_offset_t0: 0,
            interval_t1: 30,
            timestamp: -1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(6..=8).contains(&self.code_length) {
            return Err(super::invalid("code_length outside 6..8"));
        }
        if !(0..=2147483647).contains(&self.epoch_offset_t0) {
            return Err(super::invalid("epoch_offset_t0 outside 0..2147483647"));
        }
        if !(1..=86400).contains(&self.interval_t1) {
            return Err(super::invalid("interval_t1 outside 1..86400"));
        }
        if !(-1..=2147483647).contains(&self.timestamp) {
            return Err(super::invalid("timestamp outside -1..2147483647"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_totp", self, data, max, |input, args| {
            GenerateTOTP.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_totp",4310,super::Bytes,super::Text).with_metadata(info!("crypto","Apply Generate TOTP to local input.",["互操作"],"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","text")).variable_output().with_sample_args("{\"timestamp\":59}")}
