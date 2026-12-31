// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Salsa20 operation.
 * -----------------------------------------------------------------------------
 */

use salsa20::{
    Salsa8, Salsa12, Salsa20,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek},
};

use super::{Failure, Param};

/// Salsa20 operation
struct Salsa20Op;

impl Salsa20Op {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_bytes = args
            .first()
            .map(super::key_bytes)
            .transpose()?
            .unwrap_or_default();
        let nonce_bytes = args
            .get(1)
            .map(super::key_bytes)
            .transpose()?
            .unwrap_or_default();
        let counter = args.get(2).and_then(|v| v.as_f64()).unwrap_or(0.0) as u64;
        let rounds = args.get(3).and_then(|v| v.as_str()).unwrap_or("20");
        let input_format = args.get(4).and_then(|v| v.as_str()).unwrap_or("Raw");
        let output_format = args.get(5).and_then(|v| v.as_str()).unwrap_or("Raw");

        if key_bytes.len() != 16 && key_bytes.len() != 32 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes. Salsa20 uses 16 or 32 bytes.",
                    key_bytes.len()
                ),
            });
        }
        if nonce_bytes.len() != 8 {
            return Err(Failure::InvalidArgument {
                name: "Nonce".to_string(),
                reason: format!(
                    "Invalid nonce length: {} bytes. Salsa20 uses 8 bytes.",
                    nonce_bytes.len()
                ),
            });
        }

        let mut data = if input_format == "Hex" {
            hex::decode(
                String::from_utf8_lossy(&input)
                    .trim()
                    .replace([' ', '\n'], ""),
            )
            .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let final_key = if key_bytes.len() == 16 {
            let mut k = Vec::with_capacity(32);
            k.extend_from_slice(&key_bytes);
            k.extend_from_slice(&key_bytes);
            k
        } else {
            key_bytes
        };

        match rounds {
            "20" => {
                let mut cipher = Salsa20::new_from_slices(&final_key, &nonce_bytes)
                    .map_err(|e| Failure::ProcessingError(format!("Salsa20 init failed: {}", e)))?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut data);
            }
            "12" => {
                let mut cipher = Salsa12::new_from_slices(&final_key, &nonce_bytes)
                    .map_err(|e| Failure::ProcessingError(format!("Salsa12 init failed: {}", e)))?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut data);
            }
            "8" => {
                let mut cipher = Salsa8::new_from_slices(&final_key, &nonce_bytes)
                    .map_err(|e| Failure::ProcessingError(format!("Salsa8 init failed: {}", e)))?;
                cipher.seek(counter * 64);
                cipher.apply_keystream(&mut data);
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Rounds".to_string(),
                    reason: format!("Unsupported rounds: {}", rounds),
                });
            }
        }

        if output_format == "Hex" {
            Ok(hex::encode(data).into_bytes())
        } else {
            Ok(data)
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum RoundsChoice {
    #[serde(rename = "20")]
    V0,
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
    rounds: RoundsChoice,
    input: InputChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            nonce: "".into(),
            counter: 0,
            rounds: RoundsChoice::V0,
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
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("salsa20", self, data, max, |input, args| {
            Salsa20Op.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("salsa20",4000,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply Salsa20 to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"nonce\":\"aaaaaaaa\"}")}
