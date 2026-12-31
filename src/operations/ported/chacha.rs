// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the ChaCha operation.
 * -----------------------------------------------------------------------------
 */

use byteorder::{LittleEndian, WriteBytesExt};

use super::{Failure, Param};

/// ChaCha operation
struct ChaCha;

impl ChaCha {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let nonce_str = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
        let counter_val = args.get(2).and_then(|v| v.as_f64()).unwrap_or(0.0) as u32;
        let rounds = args
            .get(3)
            .and_then(|v| v.as_str())
            .unwrap_or("20")
            .parse::<u32>()
            .unwrap_or(20);
        let input_format = args.get(4).and_then(|v| v.as_str()).unwrap_or("Hex");
        let output_format = args.get(5).and_then(|v| v.as_str()).unwrap_or("Raw");

        let key = parse_arg_bytes(key_str)?;
        if key.len() != 16 && key.len() != 32 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes. ChaCha uses a key of 16 or 32 bytes.",
                    key.len()
                ),
            });
        }

        let nonce = parse_arg_bytes(nonce_str)?;
        if nonce.len() != 8 && nonce.len() != 12 {
            return Err(Failure::InvalidArgument {
                name: "Nonce".to_string(),
                reason: format!(
                    "Invalid nonce length: {} bytes. ChaCha uses a nonce of 8 or 12 bytes.",
                    nonce.len()
                ),
            });
        }

        let input_data = if input_format == "Hex" {
            let input_str = String::from_utf8(input)
                .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;
            hex::decode(input_str.trim().replace(" ", "").replace("0x", ""))
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let mut output = Vec::with_capacity(input_data.len());
        let mut counter_int = counter_val;
        let counter_len = 16 - nonce.len();

        for chunk in input_data.chunks(64) {
            let mut counter_bytes = Vec::new();
            counter_bytes
                .write_u32::<LittleEndian>(counter_int)
                .unwrap();
            while counter_bytes.len() < counter_len {
                counter_bytes.push(0);
            }
            if counter_bytes.len() > counter_len {
                counter_bytes.truncate(counter_len);
            }

            let stream = chacha_block(&key, &nonce, &counter_bytes, rounds);
            for (i, &byte) in chunk.iter().enumerate() {
                output.push(byte ^ stream[i]);
            }
            counter_int = counter_int.wrapping_add(1);
        }

        if output_format == "Hex" {
            Ok(hex::encode(output).into_bytes())
        } else {
            Ok(output)
        }
    }
}

fn parse_arg_bytes(s: &str) -> Result<Vec<u8>, Failure> {
    if s.is_empty() {
        Ok(vec![])
    } else if let Some(hex_input) = s.strip_prefix("0x") {
        hex::decode(hex_input).map_err(|e| Failure::InvalidArgument {
            name: "Argument".to_string(),
            reason: e.to_string(),
        })
    } else {
        Ok(s.as_bytes().to_vec())
    }
}

fn chacha_block(key: &[u8], nonce: &[u8], counter: &[u8], rounds: u32) -> [u8; 64] {
    let tau = b"expand 16-byte k";
    let sigma = b"expand 32-byte k";

    let mut state = [0u32; 16];
    let constants = if key.len() == 16 { tau } else { sigma };

    for (i, chunk) in constants.chunks(4).enumerate() {
        state[i] = u32::from_le_bytes(chunk.try_into().unwrap());
    }

    if key.len() == 16 {
        for (i, chunk) in key.chunks(4).enumerate() {
            state[i + 4] = u32::from_le_bytes(chunk.try_into().unwrap());
            state[i + 8] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
    } else {
        for (i, chunk) in key.chunks(4).enumerate() {
            state[i + 4] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
    }

    let mut idx = 12;
    for chunk in counter.chunks(4) {
        if idx < 16 {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            state[idx] = u32::from_le_bytes(b);
            idx += 1;
        }
    }
    for chunk in nonce.chunks(4) {
        if idx < 16 {
            let mut b = [0u8; 4];
            b[..chunk.len()].copy_from_slice(chunk);
            state[idx] = u32::from_le_bytes(b);
            idx += 1;
        }
    }

    let initial_state = state;

    for _ in 0..(rounds / 2) {
        quarterround(&mut state, 0, 4, 8, 12);
        quarterround(&mut state, 1, 5, 9, 13);
        quarterround(&mut state, 2, 6, 10, 14);
        quarterround(&mut state, 3, 7, 11, 15);
        quarterround(&mut state, 0, 5, 10, 15);
        quarterround(&mut state, 1, 6, 11, 12);
        quarterround(&mut state, 2, 7, 8, 13);
        quarterround(&mut state, 3, 4, 9, 14);
    }

    let mut output = [0u8; 64];
    for i in 0..16 {
        let val = state[i].wrapping_add(initial_state[i]);
        let bytes = val.to_le_bytes();
        output[i * 4..i * 4 + 4].copy_from_slice(&bytes);
    }

    output
}

fn quarterround(x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    x[a] = x[a].wrapping_add(x[b]);
    x[d] ^= x[a];
    x[d] = x[d].rotate_left(16);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] ^= x[c];
    x[b] = x[b].rotate_left(12);
    x[a] = x[a].wrapping_add(x[b]);
    x[d] ^= x[a];
    x[d] = x[d].rotate_left(8);
    x[c] = x[c].wrapping_add(x[d]);
    x[b] ^= x[c];
    x[b] = x[b].rotate_left(7);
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
            input: InputChoice::V1,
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
        super::apply("chacha", self, data, max, |input, args| {
            ChaCha.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("chacha",3990,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply ChaCha to local input.",["互操作"],"414243","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"nonce\":\"aaaaaaaaaaaa\"}")}
