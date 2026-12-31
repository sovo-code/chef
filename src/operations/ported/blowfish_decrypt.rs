// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Blowfish Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use blowfish::Blowfish;
use byteorder::BE;
use cipher::{Block, BlockDecrypt, BlockEncrypt, KeyInit};

use super::{Failure, Param};

/// Blowfish Decrypt operation
///
/// Blowfish is a symmetric-key block cipher designed in 1993 by Bruce Schneier
/// and included in a large number of cipher suites and encryption products.
/// AES now receives more attention.
struct BlowfishDecrypt;

impl BlowfishDecrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = Self::parse_arg_bytes(args.first(), args.first())?;
        let iv = Self::parse_arg_bytes(args.get(1), args.get(1))?;
        let mode = args.get(2).and_then(|a| a.as_str()).unwrap_or("CBC");
        let input_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let output_type = args.get(4).and_then(|a| a.as_str()).unwrap_or("Raw");

        // Validate key length (Blowfish: 4-56 bytes)
        if key.len() < 4 || key.len() > 56 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: format!(
                    "Invalid key length: {} bytes. Blowfish's key length needs to be between 4 and 56 bytes (32-448 bits).",
                    key.len()
                ),
            });
        }

        // Validate IV length for non-ECB modes
        if mode != "ECB" && !iv.is_empty() && iv.len() != 8 {
            return Err(Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: format!("Invalid IV length: {} bytes. Expected 8 bytes.", iv.len()),
            });
        }

        // Parse input
        let input_bytes = if input_type == "Hex" {
            hex::decode(input).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };

        // Default IV to 8 null bytes if empty
        let iv = if iv.is_empty() { vec![0u8; 8] } else { iv };

        let mode_lower = mode.to_lowercase();

        let result = match mode_lower.as_str() {
            "ecb" => self.decrypt_ecb(&key, &input_bytes),
            "cbc" => self.decrypt_cbc(&key, &iv, &input_bytes),
            "cfb" => self.decrypt_cfb(&key, &iv, &input_bytes),
            "ofb" => self.decrypt_ofb(&key, &iv, &input_bytes),
            "ctr" => self.decrypt_ctr(&key, &iv, &input_bytes),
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

impl BlowfishDecrypt {
    /// Parse an Param as bytes (supports Hex, UTF8, Latin1, Base64)
    fn parse_arg_bytes(arg: Option<&Param>, _arg2: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// PKCS#7 padding removal
    fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, Failure> {
        if data.is_empty() {
            return Err(Failure::ProcessingError("Empty input data".to_string()));
        }
        let padding_len = data[data.len() - 1] as usize;
        if padding_len == 0 || padding_len > 8 {
            return Err(Failure::ProcessingError("Invalid padding".to_string()));
        }
        if data.len() < padding_len {
            return Err(Failure::ProcessingError("Invalid padding".to_string()));
        }
        // Verify padding
        for i in 0..padding_len {
            if data[data.len() - 1 - i] != padding_len as u8 {
                return Err(Failure::ProcessingError("Invalid padding".to_string()));
            }
        }
        Ok(data[..data.len() - padding_len].to_vec())
    }

    /// Decrypt data in ECB mode
    fn decrypt_ecb(&self, key: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        if input.len() % 8 != 0 {
            return Err(Failure::InvalidInput(
                "Input length must be a multiple of 8 bytes for ECB mode".to_string(),
            ));
        }

        let cipher: Blowfish<BE> =
            Blowfish::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Invalid key length".to_string(),
            })?;

        let mut result = Vec::with_capacity(input.len());
        for chunk in input.chunks(8) {
            let mut block = Block::<Blowfish<BE>>::default();
            block.clone_from_slice(chunk);
            cipher.decrypt_block(&mut block);
            result.extend_from_slice(block.as_slice());
        }

        // `Blowfish Encrypt` applies PKCS#7 padding in ECB just as it does in
        // CBC, and `decrypt_cbc` below strips it. ECB did not, so decrypting
        // returned the plaintext with its padding bytes still attached —
        // "secret message\x02\x02" instead of "secret message".
        Self::pkcs7_unpad(&result)
    }

    /// Decrypt data in CBC mode
    fn decrypt_cbc(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        if input.len() % 8 != 0 {
            return Err(Failure::InvalidInput(
                "Input length must be a multiple of 8 bytes for CBC mode".to_string(),
            ));
        }

        let cipher: Blowfish<BE> =
            Blowfish::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Invalid key length".to_string(),
            })?;

        let mut prev_block = Block::<Blowfish<BE>>::default();
        prev_block.clone_from_slice(iv);
        let mut result = Vec::with_capacity(input.len());

        for chunk in input.chunks(8) {
            let mut block = Block::<Blowfish<BE>>::default();
            block.clone_from_slice(chunk);

            cipher.decrypt_block(&mut block);

            // XOR with previous block
            for i in 0..8 {
                block[i] ^= prev_block[i];
            }

            prev_block.clone_from_slice(chunk);
            result.extend_from_slice(block.as_slice());
        }

        Self::pkcs7_unpad(&result)
    }

    /// Decrypt data in CFB mode
    fn decrypt_cfb(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        // CFB mode doesn't require padding
        let cipher: Blowfish<BE> =
            Blowfish::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Invalid key length".to_string(),
            })?;

        let mut result = Vec::with_capacity(input.len());
        let mut register = Block::<Blowfish<BE>>::default();
        register.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            // Encrypt the register (full block)
            let mut encrypted_reg = register;
            cipher.encrypt_block(&mut encrypted_reg);

            // XOR with ciphertext to get plaintext
            let mut block = Block::<Blowfish<BE>>::default();
            block[..chunk.len()].clone_from_slice(chunk);
            for i in 0..chunk.len() {
                block[i] ^= encrypted_reg[i];
            }

            // Update register with ciphertext (shift and append)
            let chunk_len = chunk.len();
            for i in chunk_len..8 {
                register[i - chunk_len] = register[i];
            }
            for (i, &v) in chunk.iter().enumerate() {
                register[8 - chunk_len + i] = v;
            }

            result.extend_from_slice(block.as_slice());
        }

        Ok(result)
    }

    /// Decrypt data in OFB mode
    fn decrypt_ofb(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        // OFB mode doesn't require padding (same as encryption)
        let cipher: Blowfish<BE> =
            Blowfish::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Invalid key length".to_string(),
            })?;

        let mut result = Vec::with_capacity(input.len());
        let mut register = Block::<Blowfish<BE>>::default();
        register.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            // Encrypt the register (full block)
            let mut encrypted_reg = register;
            cipher.encrypt_block(&mut encrypted_reg);
            register = encrypted_reg;

            // XOR with ciphertext to get plaintext
            let mut block = Block::<Blowfish<BE>>::default();
            block[..chunk.len()].clone_from_slice(chunk);
            for i in 0..chunk.len() {
                block[i] ^= encrypted_reg[i];
            }

            result.extend_from_slice(block.as_slice());
        }

        Ok(result)
    }

    /// Decrypt data in CTR mode
    fn decrypt_ctr(&self, key: &[u8], iv: &[u8], input: &[u8]) -> Result<Vec<u8>, Failure> {
        // CTR mode doesn't require padding (same as encryption)
        let cipher: Blowfish<BE> =
            Blowfish::new_from_slice(key).map_err(|_| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Invalid key length".to_string(),
            })?;

        let mut result = Vec::with_capacity(input.len());
        let mut counter = Block::<Blowfish<BE>>::default();
        counter.clone_from_slice(iv);

        for chunk in input.chunks(8) {
            // Encrypt the counter (full block)
            let mut counter_block = counter;
            cipher.encrypt_block(&mut counter_block);

            // XOR with ciphertext to get plaintext
            let mut block = Block::<Blowfish<BE>>::default();
            block[..chunk.len()].clone_from_slice(chunk);
            for i in 0..chunk.len() {
                block[i] ^= counter_block[i];
            }

            // Increment counter
            let mut carry = 1u64;
            for i in (0..8).rev() {
                let val = counter[i] as u64 + carry;
                counter[i] = val as u8;
                carry = val >> 8;
            }

            result.extend_from_slice(block.as_slice());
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
            input: InputChoice::V1,
            output: OutputChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("blowfish_decrypt", self, data, max, |input, args| {
            BlowfishDecrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("blowfish_decrypt",3890,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply Blowfish Decrypt to local input.",["互操作"],"940e3565c97d952d","text")).with_sample_args("{\"key\":\"0123456789abcdef\",\"iv\":\"12345678\"}")}
