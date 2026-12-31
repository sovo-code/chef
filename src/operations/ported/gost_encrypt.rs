// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, KeyInit};
use generic_array::GenericArray;
use kuznyechik::Kuznyechik;
use magma::Magma;

use super::{Failure, Param};

/// GOST Encrypt operation
struct GostEncrypt;

impl GostEncrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = Self::parse_arg_bytes(args.first())?;
        let iv = Self::parse_arg_bytes(args.get(1))?;
        let input_type = args.get(2).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let algorithm = args
            .get(4)
            .and_then(|a| a.as_str())
            .unwrap_or("GOST 28147 (1989)");
        let block_mode = args.get(6).and_then(|a| a.as_str()).unwrap_or("ECB");
        let padding = args.get(8).and_then(|a| a.as_str()).unwrap_or("PKCS5");

        let input_bytes = if input_type == "Hex" {
            hex::decode(&input).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };

        if padding == "NO"
            && !input_bytes
                .len()
                .is_multiple_of(if algorithm.contains("Kuznyechik") {
                    16
                } else {
                    8
                })
        {
            return Err(Failure::InvalidInput("Incomplete GOST block".into()));
        }
        let result = match algorithm {
            "GOST 28147 (1989)" | "GOST R 34.12 (Magma, 2015)" => {
                if key.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "Key must be 32 bytes".to_string(),
                    });
                }
                self.process::<Magma>(&key, &iv, &input_bytes, block_mode, padding, true)?
            }
            "GOST R 34.12 (Kuznyechik, 2015)" => {
                if key.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "Key must be 32 bytes".to_string(),
                    });
                }
                self.process::<Kuznyechik>(&key, &iv, &input_bytes, block_mode, padding, true)?
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Algorithm".to_string(),
                    reason: format!("Unsupported algorithm: {}", algorithm),
                });
            }
        };

        let output_bytes = if output_type == "Hex" {
            hex::encode(result).into_bytes()
        } else {
            result
        };

        Ok(output_bytes)
    }
}

impl GostEncrypt {
    fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
        let padding_len = block_size - (data.len() % block_size);
        let mut padded = data.to_vec();
        padded.extend(vec![padding_len as u8; padding_len]);
        padded
    }

    fn process<C>(
        &self,
        key: &[u8],
        iv: &[u8],
        input: &[u8],
        mode: &str,
        padding: &str,
        encrypt: bool,
    ) -> Result<Vec<u8>, Failure>
    where
        C: BlockCipher + cipher::BlockSizeUser + KeyInit + BlockEncrypt + BlockDecrypt,
    {
        let block_size = C::block_size();
        let key_arr = GenericArray::from_slice(key);
        let cipher = C::new(key_arr);

        let data = if padding == "PKCS5" || padding == "PKCS7" {
            Self::pkcs7_pad(input, block_size)
        } else {
            input.to_vec()
        };

        if data.len() % block_size != 0 {
            return Err(Failure::InvalidArgument {
                name: "Input".to_string(),
                reason: format!("Input length must be a multiple of {} bytes", block_size),
            });
        }

        match mode {
            "ECB" => {
                let mut result = Vec::with_capacity(data.len());
                for chunk in data.chunks(block_size) {
                    let mut block = GenericArray::clone_from_slice(chunk);
                    if encrypt {
                        cipher.encrypt_block(&mut block);
                    } else {
                        cipher.decrypt_block(&mut block);
                    }
                    result.extend_from_slice(block.as_slice());
                }
                Ok(result)
            }
            "CBC" => {
                let mut result = Vec::with_capacity(data.len());
                let mut prev_block = if iv.is_empty() {
                    vec![0u8; block_size]
                } else if iv.len() != block_size {
                    return Err(Failure::InvalidArgument {
                        name: "IV".to_string(),
                        reason: format!("IV must be {} bytes", block_size),
                    });
                } else {
                    iv.to_vec()
                };

                for chunk in data.chunks(block_size) {
                    let mut block = GenericArray::clone_from_slice(chunk);
                    if encrypt {
                        for i in 0..block_size {
                            block[i] ^= prev_block[i];
                        }
                        cipher.encrypt_block(&mut block);
                        prev_block.copy_from_slice(block.as_slice());
                    } else {
                        let next_prev = chunk.to_vec();
                        cipher.decrypt_block(&mut block);
                        for i in 0..block_size {
                            block[i] ^= prev_block[i];
                        }
                        prev_block = next_prev;
                    }
                    result.extend_from_slice(block.as_slice());
                }
                Ok(result)
            }
            _ => Err(Failure::InvalidArgument {
                name: "Block mode".to_string(),
                reason: format!("Unsupported mode: {}", mode),
            }),
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputTypeChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Raw")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputTypeChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Raw")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum AlgorithmChoice {
    #[serde(rename = "GOST R 34.12 (Magma, 2015)")]
    V0,
    #[serde(rename = "GOST R 34.12 (Kuznyechik, 2015)")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum SboxChoice {
    #[serde(rename = "E-TEST")]
    V0,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum BlockModeChoice {
    #[serde(rename = "ECB")]
    V0,
    #[serde(rename = "CBC")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum KeyMeshingModeChoice {
    #[serde(rename = "NO")]
    V0,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum PaddingChoice {
    #[serde(rename = "PKCS5")]
    V0,
    #[serde(rename = "NO")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    iv: String,
    input_type: InputTypeChoice,
    output_type: OutputTypeChoice,
    algorithm: AlgorithmChoice,
    sbox: SboxChoice,
    block_mode: BlockModeChoice,
    key_meshing_mode: KeyMeshingModeChoice,
    padding: PaddingChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            iv: "".into(),
            input_type: InputTypeChoice::V1,
            output_type: OutputTypeChoice::V0,
            algorithm: AlgorithmChoice::V0,
            sbox: SboxChoice::V0,
            block_mode: BlockModeChoice::V0,
            key_meshing_mode: KeyMeshingModeChoice::V0,
            padding: PaddingChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_encrypt", self, data, max, |input, args| {
            GostEncrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_encrypt",4450,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply GOST Encrypt to local data.",["互操作"],"Hello","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\"}")}
