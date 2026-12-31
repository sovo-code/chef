// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate HOTP operation.
 * -----------------------------------------------------------------------------
 */

use hmac::{Hmac, Mac};
use sha1::Sha1;

use super::{Failure, Param};

/// Generate HOTP operation
struct GenerateHOTPOp;

impl GenerateHOTPOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let name = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let digits = args.get(1).and_then(|a| a.as_usize()).unwrap_or(6);
        let counter = args.get(2).and_then(|a| a.as_i64()).unwrap_or(0);

        if !(6..=8).contains(&digits) {
            return Err(Failure::InvalidArgument {
                name: "Code length".to_string(),
                reason: "Code length must be between 6 and 8 digits".to_string(),
            });
        }
        if counter < 0 {
            return Err(Failure::InvalidArgument {
                name: "Counter".to_string(),
                reason: "Counter must not be negative".to_string(),
            });
        }

        let secret = if input.is_empty() {
            Vec::new()
        } else {
            let input_str = String::from_utf8_lossy(&input);
            let cleaned = input_str
                .to_uppercase()
                .replace(|c: char| c.is_whitespace(), "");
            data_encoding::BASE32_NOPAD
                .decode(cleaned.as_bytes())
                .map_err(|_| Failure::InvalidInput("Invalid Base32 secret".to_string()))?
        };

        if secret.is_empty() && !input.is_empty() {
            return Err(Failure::ProcessingError("Invalid secret".to_string()));
        }

        let mut hmac = Hmac::<Sha1>::new_from_slice(&secret).map_err(|_| {
            Failure::ProcessingError("Invalid secret length for HMAC-SHA1".to_string())
        })?;

        hmac.update(&counter.to_be_bytes());
        let result = hmac.finalize().into_bytes();

        let offset = (result[19] & 0xf) as usize;
        let bin_code = (((result[offset] & 0x7f) as u32) << 24)
            | ((result[offset + 1] as u32) << 16)
            | ((result[offset + 2] as u32) << 8)
            | (result[offset + 3] as u32);

        let code = bin_code % 10u32.pow(digits as u32);
        let code_str = format!("{:0width$}", code, width = digits);

        let secret_b32 = data_encoding::BASE32_NOPAD.encode(&secret);
        let uri = format!(
            "otpauth://hotp/{}?secret={}&counter={}&digits={}&algorithm=SHA1",
            url::form_urlencoded::byte_serialize(name.as_bytes()).collect::<String>(),
            secret_b32,
            counter,
            digits
        );

        Ok(format!("URI: {}\n\nPassword: {}", uri, code_str).into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    name: String,
    #[schemars(range(min = 6, max = 8))]
    code_length: i64,
    #[schemars(range(min = 0, max = 4294967295i64))]
    counter: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            name: "".into(),
            code_length: 6,
            counter: 0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(6..=8).contains(&self.code_length) {
            return Err(super::invalid("code_length outside 6..8"));
        }
        if !(0..=4294967295).contains(&self.counter) {
            return Err(super::invalid("counter outside 0..4294967295"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_hotp", self, data, max, |input, args| {
            GenerateHOTPOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_hotp",4100,super::Bytes,super::Text).with_metadata(info!("crypto","The HMAC-based One-Time Password algorithm (HOTP) is an algorithm that computes a one-time password from a shared secret key and an incrementing counter.",["互操作"],"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","text")).with_sample_args("{}")}
