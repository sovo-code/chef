// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the XSalsa20 operation.
 * -----------------------------------------------------------------------------
 */

use salsa20::{
    XSalsa8, XSalsa12, XSalsa20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};

use super::{Failure, Param};

/// XSalsa20 operation
///
/// XSalsa20 is a variant of the Salsa20 stream cipher designed by Daniel J. Bernstein; XSalsa uses longer nonces.
struct XSalsa20Op;

impl XSalsa20Op {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_bytes = super::key_bytes(args.first().ok_or(Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Missing".to_string(),
        })?)?;
        let nonce_bytes = super::key_bytes(args.get(1).ok_or(Failure::InvalidArgument {
            name: "Nonce".to_string(),
            reason: "Missing".to_string(),
        })?)?;
        let counter = args.get(2).and_then(|a| a.as_f64()).unwrap_or(0.0) as u64;
        let rounds = args.get(3).and_then(|a| a.as_str()).unwrap_or("20");
        let input_format = args.get(4).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_format = args.get(5).and_then(|a| a.as_str()).unwrap_or("Raw");

        if key_bytes.len() != 32 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes. XSalsa uses a 32-byte key.",
                    key_bytes.len()
                ),
            });
        }

        if nonce_bytes.len() != 24 {
            return Err(Failure::InvalidArgument {
                name: "Nonce".to_string(),
                reason: format!(
                    "Invalid nonce length: {} bytes. XSalsa20 uses a nonce of 24 bytes.",
                    nonce_bytes.len()
                ),
            });
        }

        let input_data = if input_format == "Hex" {
            hex::decode(String::from_utf8_lossy(&input).trim())
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let mut output_data = input_data;

        match rounds {
            "20" => {
                let mut cipher =
                    XSalsa20::new_from_slices(&key_bytes, &nonce_bytes).map_err(|e| {
                        Failure::ProcessingError(format!("Invalid key or nonce: {}", e))
                    })?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut output_data);
            }
            "12" => {
                let mut cipher = XSalsa12::new_from_slices(&key_bytes, &nonce_bytes)
                    .map_err(|e| Failure::ProcessingError(format!("Invalid key or nonce: {e}")))?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut output_data);
            }
            "8" => {
                let mut cipher = XSalsa8::new_from_slices(&key_bytes, &nonce_bytes)
                    .map_err(|e| Failure::ProcessingError(format!("Invalid key or nonce: {e}")))?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut output_data);
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Rounds".to_string(),
                    reason: "Invalid number of rounds. Choose 20, 12, or 8.".to_string(),
                });
            }
        }

        if output_format == "Hex" {
            Ok(hex::encode(output_data).into_bytes())
        } else {
            Ok(output_data)
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Raw")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    nonce: String,
    #[schemars(range(min = 0, max = 4294967295i64))]
    counter: i64,
    #[schemars(range(min = 20, max = 20))]
    rounds: i64,
    input: InputChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            nonce: "".into(),
            counter: 0,
            rounds: 20,
            input: InputChoice::V0,
            output: OutputChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=4294967295).contains(&self.counter) {
            return Err(super::invalid("counter outside 0..4294967295"));
        }
        if !(20..=20).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 20..20"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("xsalsa20", self, data, max, |input, args| {
            XSalsa20Op.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("xsalsa20",4010,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply XSalsa20 to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"nonce\":\"aaaaaaaaaaaaaaaaaaaaaaaa\"}")}
