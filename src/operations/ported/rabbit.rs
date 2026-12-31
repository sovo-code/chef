// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Rabbit operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

struct RabbitState {
    x: [u32; 8],
    c: [u32; 8],
    carry: u32,
}

impl RabbitState {
    fn update(&mut self) {
        const A: [u32; 8] = [
            0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d, 0xd34d34d3, 0x34d34d34, 0x4d34d34d,
            0xd34d34d3,
        ];
        for (counter, increment) in self.c.iter_mut().zip(A) {
            let sum = *counter as u64 + increment as u64 + self.carry as u64;
            *counter = sum as u32;
            self.carry = (sum >> 32) as u32;
        }
        let mut g = [0u32; 8];
        for index in 0..8 {
            let value = self.x[index].wrapping_add(self.c[index]) as u64;
            let square = value * value;
            g[index] = square as u32 ^ (square >> 32) as u32;
        }
        self.x = [
            g[0].wrapping_add(g[7].rotate_left(16))
                .wrapping_add(g[6].rotate_left(16)),
            g[1].wrapping_add(g[0].rotate_left(8)).wrapping_add(g[7]),
            g[2].wrapping_add(g[1].rotate_left(16))
                .wrapping_add(g[0].rotate_left(16)),
            g[3].wrapping_add(g[2].rotate_left(8)).wrapping_add(g[1]),
            g[4].wrapping_add(g[3].rotate_left(16))
                .wrapping_add(g[2].rotate_left(16)),
            g[5].wrapping_add(g[4].rotate_left(8)).wrapping_add(g[3]),
            g[6].wrapping_add(g[5].rotate_left(16))
                .wrapping_add(g[4].rotate_left(16)),
            g[7].wrapping_add(g[6].rotate_left(8)).wrapping_add(g[5]),
        ];
    }

    fn keystream(&mut self, little_endian: bool) -> [u8; 16] {
        self.update();
        let words = [
            (self.x[6] >> 16) ^ (self.x[1] & 0xffff),
            (self.x[6] & 0xffff) ^ (self.x[3] >> 16),
            (self.x[4] >> 16) ^ (self.x[7] & 0xffff),
            (self.x[4] & 0xffff) ^ (self.x[1] >> 16),
            (self.x[2] >> 16) ^ (self.x[5] & 0xffff),
            (self.x[2] & 0xffff) ^ (self.x[7] >> 16),
            (self.x[0] >> 16) ^ (self.x[3] & 0xffff),
            (self.x[0] & 0xffff) ^ (self.x[5] >> 16),
        ];
        let mut stream = [0; 16];
        for (index, word) in words.into_iter().enumerate() {
            stream[index * 2] = (word >> 8) as u8;
            stream[index * 2 + 1] = word as u8;
        }
        if little_endian {
            stream.reverse();
        }
        stream
    }
}

fn rabbit_state(key: &[u8], iv: &[u8], little_endian: bool) -> RabbitState {
    let mut k = [0u16; 8];
    for index in 0..8 {
        k[index] = if little_endian {
            u16::from_le_bytes([key[index * 2], key[index * 2 + 1]])
        } else {
            u16::from_be_bytes([key[14 - index * 2], key[15 - index * 2]])
        };
    }
    let mut state = RabbitState {
        x: std::array::from_fn(|index| {
            if index % 2 == 0 {
                ((k[(index + 1) % 8] as u32) << 16) | k[index] as u32
            } else {
                ((k[(index + 5) % 8] as u32) << 16) | k[(index + 4) % 8] as u32
            }
        }),
        c: std::array::from_fn(|index| {
            if index % 2 == 0 {
                ((k[(index + 4) % 8] as u32) << 16) | k[(index + 5) % 8] as u32
            } else {
                ((k[index] as u32) << 16) | k[(index + 1) % 8] as u32
            }
        }),
        carry: 0,
    };
    for _ in 0..4 {
        state.update();
    }
    for index in 0..8 {
        state.c[index] ^= state.x[(index + 4) % 8];
    }
    if iv.len() == 8 {
        let bytes = if little_endian {
            iv.to_vec()
        } else {
            iv.iter().rev().copied().collect()
        };
        let iv0 = u32::from_be_bytes([bytes[3], bytes[2], bytes[1], bytes[0]]);
        let iv1 = u32::from_be_bytes([bytes[7], bytes[6], bytes[3], bytes[2]]);
        let iv2 = u32::from_be_bytes([bytes[7], bytes[6], bytes[5], bytes[4]]);
        let iv3 = u32::from_be_bytes([bytes[5], bytes[4], bytes[1], bytes[0]]);
        for (index, value) in [iv0, iv1, iv2, iv3, iv0, iv1, iv2, iv3]
            .into_iter()
            .enumerate()
        {
            state.c[index] ^= value;
        }
        for _ in 0..4 {
            state.update();
        }
    }
    state
}

/// Rabbit operation
struct RabbitOp;

impl RabbitOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_arg = args.first().ok_or(Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Missing".to_string(),
        })?;
        let iv_arg = args.get(1).ok_or(Failure::InvalidArgument {
            name: "IV".to_string(),
            reason: "Missing".to_string(),
        })?;
        let endianness = args.get(2).and_then(|v| v.as_str()).unwrap_or("Big");
        let input_type = args.get(3).and_then(|v| v.as_str()).unwrap_or("Raw");
        let output_type = args.get(4).and_then(|v| v.as_str()).unwrap_or("Raw");

        let key_bytes = super::key_bytes(key_arg)?;
        let iv_bytes = super::key_bytes(iv_arg)?;

        if key_bytes.len() != 16 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes (expected: 16)",
                    key_bytes.len()
                ),
            });
        }
        if !iv_bytes.is_empty() && iv_bytes.len() != 8 {
            return Err(Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: format!(
                    "Invalid IV length: {} bytes (expected: 0 or 8)",
                    iv_bytes.len()
                ),
            });
        }

        let mut data = if input_type == "Hex" {
            let s = String::from_utf8_lossy(&input).replace([' ', '\n', '\r'], "");
            hex::decode(s)
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let little_endian = match endianness {
            "Big" => false,
            "Little" => true,
            value => {
                return Err(Failure::InvalidArgument {
                    name: "Endianness".to_string(),
                    reason: format!("expected Big or Little, got '{value}'"),
                });
            }
        };
        let mut state = rabbit_state(&key_bytes, &iv_bytes, little_endian);
        let data_len = data.len();
        for (block_index, block) in data.chunks_mut(16).enumerate() {
            let stream = state.keystream(little_endian);
            let stream_start = if !little_endian && block.len() < 16 {
                16 - block.len()
            } else {
                0
            };
            for (index, byte) in block.iter_mut().enumerate() {
                *byte ^= stream[stream_start + index];
            }
            debug_assert!(block_index * 16 < data_len || data_len == 0);
        }

        if output_type == "Hex" {
            Ok(hex::encode(data).into_bytes())
        } else {
            Ok(data)
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EndiannessChoice {
    #[serde(rename = "Big")]
    V0,
    #[serde(rename = "Little")]
    V1,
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
    iv: String,
    endianness: EndiannessChoice,
    input: InputChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            iv: "".into(),
            endianness: EndiannessChoice::V0,
            input: InputChoice::V0,
            output: OutputChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rabbit", self, data, max, |input, args| {
            RabbitOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rabbit",4020,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply Rabbit to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef\"}")}
