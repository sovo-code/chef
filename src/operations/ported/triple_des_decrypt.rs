// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Triple DES Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use block_padding::Pkcs7;
use cipher::{BlockDecryptMut, KeyIvInit};
use des::TdesEde3;

use super::{Failure, Param};

type TdesEde3CbcDec = cbc::Decryptor<TdesEde3>;

/// Triple DES Decrypt operation
///
/// Decrypts data using Triple DES (3DES/TdesEde3) with CBC or ECB mode.
/// Key must be 16 or 24 bytes; a 16-byte key is extended to 24 by appending
/// the first 8 bytes (two-key 3DES).
struct TripleDESDecrypt;

fn parse_key_iv(
    key_str: &str,
    key_enc: &str,
    iv_str: &str,
    iv_enc: &str,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let key = decode_input_encoding(key_str, key_enc)?;
    let iv = decode_input_encoding(iv_str, iv_enc)?;
    Ok((key, iv))
}

fn decode_input_encoding(s: &str, enc: &str) -> Result<Vec<u8>, Failure> {
    match enc {
        "Hex" => hex::decode(s).map_err(|e| Failure::InvalidArgument {
            name: "encoding".to_string(),
            reason: format!("hex decode failed: {}", e),
        }),
        "Base64" => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|e| Failure::InvalidArgument {
                    name: "encoding".to_string(),
                    reason: format!("base64 decode failed: {}", e),
                })
        }
        _ => Ok(s.as_bytes().to_vec()),
    }
}

fn extend_key_to_24(key: Vec<u8>) -> Result<Vec<u8>, Failure> {
    match key.len() {
        24 => Ok(key),
        16 => {
            let mut extended = key.clone();
            extended.extend_from_slice(&key[..8]);
            Ok(extended)
        }
        n => Err(Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: format!(
                "Invalid key length: {} bytes. Triple DES requires 16 or 24 bytes.",
                n
            ),
        }),
    }
}

fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Failure> {
    if data.is_empty() {
        return Err(Failure::InvalidInput(
            "Empty data for unpadding".to_string(),
        ));
    }
    let pad_len = *data.last().unwrap() as usize;
    if pad_len == 0 || pad_len > 8 {
        return Err(Failure::InvalidInput(format!(
            "Invalid PKCS7 padding length: {}",
            pad_len
        )));
    }
    if data.len() < pad_len {
        return Err(Failure::InvalidInput(
            "Data shorter than padding".to_string(),
        ));
    }
    let (content, padding) = data.split_at(data.len() - pad_len);
    if padding.iter().any(|&b| b as usize != pad_len) {
        return Err(Failure::InvalidInput(
            "Invalid PKCS7 padding bytes".to_string(),
        ));
    }
    Ok(content.to_vec())
}

impl TripleDESDecrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let key_enc = args.get(1).and_then(|a| a.as_str()).unwrap_or("Hex");
        let iv_str = args.get(2).and_then(|a| a.as_str()).unwrap_or("");
        let iv_enc = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let mode = args.get(4).and_then(|a| a.as_str()).unwrap_or("CBC");
        let input_enc = args.get(5).and_then(|a| a.as_str()).unwrap_or("Hex");
        let output_enc = args.get(6).and_then(|a| a.as_str()).unwrap_or("Raw");

        let no_padding = mode.ends_with("NoPadding");
        let mode_base = if no_padding {
            &mode[..mode.len() - "/NoPadding".len()]
        } else {
            mode
        };

        let (raw_key, iv) = parse_key_iv(key_str, key_enc, iv_str, iv_enc)?;
        let key = extend_key_to_24(raw_key)?;

        // Decode the ciphertext
        let ciphertext = if input_enc == "Hex" {
            hex::decode(String::from_utf8_lossy(&input).trim())
                .map_err(|e| Failure::InvalidInput(format!("Hex decode of input failed: {}", e)))?
        } else {
            input
        };

        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }

        let plaintext = match mode_base {
            "CBC" => {
                if iv.len() != 8 {
                    return Err(Failure::InvalidArgument {
                        name: "IV".to_string(),
                        reason: format!("CBC mode requires 8-byte IV, got {} bytes", iv.len()),
                    });
                }
                let key_arr: [u8; 24] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Failure::ProcessingError("Key conversion failed".to_string()))?;
                let iv_arr: [u8; 8] = iv
                    .as_slice()
                    .try_into()
                    .map_err(|_| Failure::ProcessingError("IV conversion failed".to_string()))?;

                let mut buf = ciphertext.clone();
                // Ensure buffer length is a multiple of 8
                if buf.len() % 8 != 0 {
                    return Err(Failure::InvalidInput(format!(
                        "Ciphertext length {} is not a multiple of block size 8",
                        buf.len()
                    )));
                }

                if no_padding {
                    let dec = TdesEde3CbcDec::new(&key_arr.into(), &iv_arr.into());
                    dec.decrypt_padded_mut::<block_padding::NoPadding>(&mut buf)
                        .map_err(|e| Failure::ProcessingError(format!("Decryption failed: {}", e)))?
                        .to_vec()
                } else {
                    let dec = TdesEde3CbcDec::new(&key_arr.into(), &iv_arr.into());
                    dec.decrypt_padded_mut::<Pkcs7>(&mut buf)
                        .map_err(|e| {
                            Failure::ProcessingError(format!(
                                "Decryption failed (bad padding?): {}",
                                e
                            ))
                        })?
                        .to_vec()
                }
            }
            "ECB" => {
                use cipher::{BlockDecrypt, KeyInit};
                use des::TdesEde3;

                let key_arr: [u8; 24] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Failure::ProcessingError("Key conversion failed".to_string()))?;

                if ciphertext.len() % 8 != 0 {
                    return Err(Failure::InvalidInput(format!(
                        "Ciphertext length {} is not a multiple of block size 8",
                        ciphertext.len()
                    )));
                }

                let cipher = TdesEde3::new(&key_arr.into());
                let mut buf = ciphertext.clone();

                for chunk in buf.as_chunks_mut::<8>().0 {
                    let block: &mut generic_array::GenericArray<u8, _> =
                        generic_array::GenericArray::from_mut_slice(chunk);
                    cipher.decrypt_block(block);
                }

                if no_padding { buf } else { pkcs7_unpad(&buf)? }
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Mode".to_string(),
                    reason: format!("Unsupported mode: {}. Use CBC or ECB.", mode_base),
                });
            }
        };

        if output_enc == "Hex" {
            Ok(hex::encode(&plaintext).into_bytes())
        } else {
            Ok(plaintext)
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum KeyEncodingChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "UTF8")]
    V1,
    #[serde(rename = "Base64")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum IvEncodingChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "UTF8")]
    V1,
    #[serde(rename = "Base64")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "CBC")]
    V0,
    #[serde(rename = "ECB")]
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
    key_encoding: KeyEncodingChoice,
    iv: String,
    iv_encoding: IvEncodingChoice,
    mode: ModeChoice,
    input: InputChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            key_encoding: KeyEncodingChoice::V0,
            iv: "".into(),
            iv_encoding: IvEncodingChoice::V0,
            mode: ModeChoice::V0,
            input: InputChoice::V1,
            output: OutputChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("triple_des_decrypt", self, data, max, |input, args| {
            TripleDESDecrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("triple_des_decrypt",3930,super::Bytes,super::Bytes).with_metadata(info!("crypto","Decrypts data using Triple DES (3DES). Key must be 16 or 24 bytes. IV must be 8 bytes for CBC mode. Modes supported: CBC, ECB. Input/output can be Hex or Raw.",["互操作"],"e1b4595f486720b6","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef0123456789abcdef\",\"iv\":\"abcdef0123456789\"}")}
