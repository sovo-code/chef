// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SM4 Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use sm4::{
    Sm4,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
};

use super::{Failure, Param};

/// SM4 Decrypt operation
///
/// SM4 is a 128-bit block cipher, currently established as a national
/// standard (GB/T 32907-2016) of China. Supports ECB, CBC, CFB, OFB, and CTR
/// modes. PKCS#7 padding is removed for ECB and CBC unless the NoPadding
/// variant is selected.
struct Sm4Decrypt;

impl Sm4Decrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let iv_str = args.get(1).and_then(|a| a.as_str()).unwrap_or("");
        let mode = args.get(2).and_then(|a| a.as_str()).unwrap_or("CBC");
        let input_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let output_type = args.get(4).and_then(|a| a.as_str()).unwrap_or("Raw");

        let key = parse_hex_bytes(key_str).map_err(|e| Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: e,
        })?;
        let iv = if iv_str.is_empty() {
            vec![]
        } else {
            parse_hex_bytes(iv_str).map_err(|e| Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: e,
            })?
        };

        if key.len() != 16 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes. SM4 uses a key length of 16 bytes (128 bits).",
                    key.len()
                ),
            });
        }

        let no_padding = mode.ends_with("/NoPadding");
        let base_mode = if no_padding {
            &mode[..mode.len() - 10]
        } else {
            mode
        };

        if !base_mode.starts_with("ECB") && iv.len() != 16 {
            return Err(Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: format!(
                    "Invalid IV length: {} bytes. SM4 uses an IV length of 16 bytes (128 bits).",
                    iv.len()
                ),
            });
        }

        // Decode input
        let input_bytes = match input_type {
            "Hex" => {
                parse_hex_bytes(&String::from_utf8_lossy(&input)).map_err(Failure::InvalidInput)?
            }
            _ => input,
        };

        let result = match base_mode {
            "ECB" => decrypt_ecb(&key, &input_bytes, !no_padding),
            "CBC" => decrypt_cbc(&key, &iv, &input_bytes, !no_padding),
            "CFB" => decrypt_cfb(&key, &iv, &input_bytes),
            "OFB" => decrypt_ofb(&key, &iv, &input_bytes),
            "CTR" => decrypt_ctr(&key, &iv, &input_bytes),
            _ => Err(Failure::InvalidArgument {
                name: "Mode".to_string(),
                reason: format!("Unsupported mode: {}", mode),
            }),
        }?;

        let output = match output_type {
            "Hex" => hex::encode(&result).into_bytes(),
            _ => result,
        };

        Ok(output)
    }
}

/// Parse a hex string (with optional spaces) into bytes.
fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(&compact).map_err(|e| format!("hex decode failed: {}", e))
}

/// Remove PKCS#7 padding.
fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Failure> {
    let block_size = 16usize;
    if data.is_empty() {
        return Err(Failure::ProcessingError("Empty input".to_string()));
    }
    let padding_len = data[data.len() - 1] as usize;
    if padding_len == 0 || padding_len > block_size {
        return Err(Failure::ProcessingError("Invalid padding".to_string()));
    }
    if data.len() < padding_len {
        return Err(Failure::ProcessingError("Invalid padding".to_string()));
    }
    for i in 0..padding_len {
        if data[data.len() - 1 - i] != padding_len as u8 {
            return Err(Failure::ProcessingError("Invalid padding".to_string()));
        }
    }
    Ok(data[..data.len() - padding_len].to_vec())
}

/// SM4 ECB decryption.
fn decrypt_ecb(key: &[u8], input: &[u8], padding: bool) -> Result<Vec<u8>, Failure> {
    let cipher = Sm4::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("Invalid key length: {}", e)))?;

    if input.len() % 16 != 0 {
        return Err(Failure::InvalidInput(
            "Input length must be a multiple of 16 bytes for ECB mode.".to_string(),
        ));
    }

    let mut result = Vec::with_capacity(input.len());
    for chunk in input.chunks(16) {
        let mut block = *<&sm4::cipher::Block<Sm4>>::from(chunk);
        cipher.decrypt_block(&mut block);
        result.extend_from_slice(block.as_slice());
    }

    if padding {
        pkcs7_unpad(&result)
    } else {
        Ok(result)
    }
}

/// SM4 CBC decryption.
fn decrypt_cbc(key: &[u8], iv: &[u8], input: &[u8], padding: bool) -> Result<Vec<u8>, Failure> {
    let cipher = Sm4::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("Invalid key length: {}", e)))?;

    if input.len() % 16 != 0 {
        return Err(Failure::InvalidInput(
            "Input length must be a multiple of 16 bytes for CBC mode.".to_string(),
        ));
    }

    let mut result = Vec::with_capacity(input.len());
    let mut prev = *<&sm4::cipher::Block<Sm4>>::from(iv);

    for chunk in input.chunks(16) {
        let current_cipher_block = *<&sm4::cipher::Block<Sm4>>::from(chunk);
        let mut block = current_cipher_block;
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            block[i] ^= prev[i];
        }
        prev = current_cipher_block;
        result.extend_from_slice(block.as_slice());
    }

    if padding {
        pkcs7_unpad(&result)
    } else {
        Ok(result)
    }
}

/// SM4 CFB (full-block feedback) decryption.
fn decrypt_cfb(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
    let cipher = Sm4::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("Invalid key length: {}", e)))?;

    let mut result = Vec::with_capacity(input.len());
    let mut register = *<&sm4::cipher::Block<Sm4>>::from(iv);

    for chunk in input.chunks(16) {
        let mut encrypted_reg = register;
        cipher.encrypt_block(&mut encrypted_reg); // CFB uses encryption for decryption too

        let mut block = [0u8; 16];
        for (i, &byte) in chunk.iter().enumerate() {
            block[i] = byte ^ encrypted_reg[i];
        }

        // The final fragment never feeds a subsequent block.
        if chunk.len() == 16 {
            register.copy_from_slice(chunk);
        }
        result.extend_from_slice(&block[..chunk.len()]);
    }
    Ok(result)
}

/// SM4 OFB decryption (same as encryption).
fn decrypt_ofb(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
    let cipher = Sm4::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("Invalid key length: {}", e)))?;

    let mut result = Vec::with_capacity(input.len());
    let mut register = *<&sm4::cipher::Block<Sm4>>::from(iv);

    for chunk in input.chunks(16) {
        cipher.encrypt_block(&mut register);
        let keystream = register;

        for (i, &byte) in chunk.iter().enumerate() {
            result.push(byte ^ keystream[i]);
        }
    }
    Ok(result)
}

/// SM4 CTR decryption (same as encryption).
fn decrypt_ctr(key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
    let cipher = Sm4::new_from_slice(key)
        .map_err(|e| Failure::ProcessingError(format!("Invalid key length: {}", e)))?;

    let mut result = Vec::with_capacity(input.len());
    let mut counter = [0u8; 16];
    counter.copy_from_slice(iv);

    for chunk in input.chunks(16) {
        let mut counter_block = *<&sm4::cipher::Block<Sm4>>::from(&counter);
        cipher.encrypt_block(&mut counter_block);

        for (i, &byte) in chunk.iter().enumerate() {
            result.push(byte ^ counter_block[i]);
        }

        // Increment counter (big-endian)
        let mut carry: u16 = 1;
        for i in (0..16).rev() {
            let val = counter[i] as u16 + carry;
            counter[i] = val as u8;
            carry = val >> 8;
        }
    }
    Ok(result)
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "CBC")]
    V0,
    #[serde(rename = "ECB")]
    Ecb,
    #[serde(rename = "CTR")]
    Ctr,
    #[serde(rename = "CFB")]
    Cfb,
    #[serde(rename = "OFB")]
    Ofb,
    #[serde(rename = "CBC/NoPadding")]
    CbcNoPadding,
    #[serde(rename = "ECB/NoPadding")]
    EcbNoPadding,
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
            input: InputChoice::V1,
            output: OutputChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sm4_decrypt", self, data, max, |input, args| {
            Sm4Decrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sm4_decrypt",3970,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply SM4 Decrypt to local input.",["互操作"],"81d39684388d660c6c57c28e8a0e94f5","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"iv\":\"abcdef0123456789abcdef0123456789\"}")}
