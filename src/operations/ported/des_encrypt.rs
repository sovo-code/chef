// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the DES Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use cipher::{Block, BlockEncrypt, KeyInit};
use des::Des;

use super::{Failure, Param};

/// DES Encrypt operation
struct DesEncrypt;

impl DesEncrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = Self::parse_arg_bytes(args.first())?;
        let iv = Self::parse_arg_bytes(args.get(1))?;
        let mode = args.get(2).and_then(|a| a.as_str()).unwrap_or("CBC");
        let input_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_type = args.get(4).and_then(|a| a.as_str()).unwrap_or("Hex");

        if key.len() != 8 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes\n\nDES uses a key length of 8 bytes (64 bits).",
                    key.len()
                ),
            });
        }

        if mode != "ECB" && !iv.is_empty() && iv.len() != 8 {
            return Err(Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: format!(
                    "Invalid IV length: {} bytes\n\nDES uses an IV length of 8 bytes (64 bits).\nMake sure you have specified the type correctly (e.g. Hex vs UTF8).",
                    iv.len()
                ),
            });
        }

        let input_bytes = if input_type == "Hex" {
            let s = String::from_utf8_lossy(&input);
            hex::decode(s.as_ref().trim()).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };

        let iv = if iv.is_empty() { vec![0u8; 8] } else { iv };

        let padded_input = Self::pkcs7_pad(&input_bytes);
        let mode_lower = mode.to_lowercase();

        let result = match mode_lower.as_str() {
            "ecb" => self.encrypt_ecb(&key, &padded_input),
            "cbc" => self.encrypt_cbc(&key, &iv, &padded_input),
            "cfb" => self.encrypt_cfb(&key, &iv, &input_bytes),
            "ofb" => self.encrypt_ofb(&key, &iv, &input_bytes),
            "ctr" => self.encrypt_ctr(&key, &iv, &input_bytes),
            _ => Err(Failure::InvalidArgument {
                name: "Mode".to_string(),
                reason: format!("Unsupported mode: {}", mode),
            }),
        }?;

        let output_bytes = if output_type == "Hex" {
            hex::encode(result).into_bytes()
        } else {
            result
        };

        Ok(output_bytes)
    }
}

impl DesEncrypt {
    fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn pkcs7_pad(data: &[u8]) -> Vec<u8> {
        let block_size = 8;
        let padding_len = block_size - (data.len() % block_size);
        let mut padded = data.to_vec();
        padded.extend(vec![padding_len as u8; padding_len]);
        padded
    }

    fn encrypt_ecb(&self, key: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        let cipher = Des::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Invalid key length".to_string(),
        })?;

        let mut result = Vec::with_capacity(input.len());
        for chunk in input.chunks(8) {
            let mut block = Block::<Des>::default();
            block.clone_from_slice(chunk);
            cipher.encrypt_block(&mut block);
            result.extend_from_slice(block.as_slice());
        }

        Ok(result)
    }

    fn encrypt_cbc(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        let cipher = Des::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Invalid key length".to_string(),
        })?;

        let mut prev_block = Block::<Des>::default();
        prev_block.clone_from_slice(iv);
        let mut result = Vec::with_capacity(input.len());

        for chunk in input.chunks(8) {
            let mut block = Block::<Des>::default();
            block.clone_from_slice(chunk);

            for i in 0..8 {
                block[i] ^= prev_block[i];
            }

            cipher.encrypt_block(&mut block);
            prev_block.clone_from_slice(&block);
            result.extend_from_slice(block.as_slice());
        }

        Ok(result)
    }

    fn encrypt_cfb(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        let cipher = Des::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Invalid key length".to_string(),
        })?;

        let mut result = Vec::with_capacity(input.len());
        let mut register = Block::<Des>::default();
        register.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            let mut encrypted_reg = register;
            cipher.encrypt_block(&mut encrypted_reg);

            let mut block = vec![0u8; chunk.len()];
            for i in 0..chunk.len() {
                block[i] = chunk[i] ^ encrypted_reg[i];
            }

            let chunk_len = chunk.len();
            for i in chunk_len..8 {
                register[i - chunk_len] = register[i];
            }
            for (i, &v) in block.iter().enumerate() {
                register[8 - chunk_len + i] = v;
            }

            result.extend_from_slice(&block);
        }

        Ok(result)
    }

    fn encrypt_ofb(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        let cipher = Des::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Invalid key length".to_string(),
        })?;

        let mut result = Vec::with_capacity(input.len());
        let mut register = Block::<Des>::default();
        register.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            let mut encrypted_reg = register;
            cipher.encrypt_block(&mut encrypted_reg);
            register = encrypted_reg;

            let mut block = vec![0u8; chunk.len()];
            for i in 0..chunk.len() {
                block[i] = chunk[i] ^ encrypted_reg[i];
            }

            result.extend_from_slice(&block);
        }

        Ok(result)
    }

    fn encrypt_ctr(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        let cipher = Des::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Invalid key length".to_string(),
        })?;

        let mut result = Vec::with_capacity(input.len());
        let mut counter = Block::<Des>::default();
        counter.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            let mut counter_block = counter;
            cipher.encrypt_block(&mut counter_block);

            let mut block = vec![0u8; chunk.len()];
            for i in 0..chunk.len() {
                block[i] = chunk[i] ^ counter_block[i];
            }

            let mut carry = 1u64;
            for i in (0..8).rev() {
                let val = counter[i] as u64 + carry;
                counter[i] = val as u8;
                carry = val >> 8;
            }

            result.extend_from_slice(&block);
        }

        Ok(result)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "CBC")]
    V0,
    #[serde(rename = "CFB")]
    V1,
    #[serde(rename = "OFB")]
    V2,
    #[serde(rename = "CTR")]
    V3,
    #[serde(rename = "ECB")]
    V4,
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
    mode: ModeChoice,
    input: InputChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            iv: "".into(),
            mode: ModeChoice::V0,
            input: InputChoice::V0,
            output: OutputChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("des_encrypt", self, data, max, |input, args| {
            DesEncrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("des_encrypt",3900,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply DES Encrypt to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"01234567\",\"iv\":\"12345678\"}")}
