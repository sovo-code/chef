// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use cipher::{BlockDecrypt, BlockDecryptMut, BlockSizeUser, KeyInit, KeyIvInit};
use kuznyechik::Kuznyechik;
use magma::Magma;

use super::{Failure, Param};

/// GOST Decrypt operation
struct GOSTDecryptOp;

impl GOSTDecryptOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = super::key_bytes(args.first().ok_or(Failure::InvalidArgument {
            name: "Key".to_string(),
            reason: "Missing".to_string(),
        })?)?;
        let iv = super::key_bytes(&args[1])?;
        let input_type = args.get(2).and_then(|a| a.as_str()).unwrap_or("Hex");
        let output_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Raw");
        let algorithm = args
            .get(4)
            .and_then(|a| a.as_str())
            .unwrap_or("GOST R 34.12 (Magma, 2015)");
        let block_mode = args.get(6).and_then(|a| a.as_str()).unwrap_or("ECB");

        let data = if input_type == "Hex" {
            let input_str = String::from_utf8_lossy(&input).trim().to_string();
            hex::decode(input_str)
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let block_size = if algorithm.contains("Kuznyechik") {
            16
        } else {
            8
        };
        if !data.len().is_multiple_of(block_size) {
            return Err(Failure::InvalidInput("Incomplete GOST block".into()));
        }
        let iv = if iv.is_empty() {
            vec![0; block_size]
        } else {
            iv
        };
        let mut result = if algorithm.contains("Kuznyechik") {
            decrypt_gost::<Kuznyechik>(&key, &iv, &data, block_mode)?
        } else {
            // Both GOST 28147 (1989) and Magma (2015) use 64-bit blocks.
            // Magma crate implements the 2015 standard.
            decrypt_gost::<Magma>(&key, &iv, &data, block_mode)?
        };

        if args.get(8).and_then(Param::as_str) == Some("PKCS5") {
            let p = result.last().copied().unwrap_or_default() as usize;
            if p == 0 || p > block_size || !result.ends_with(&vec![p as u8; p]) {
                return Err(Failure::InvalidInput("Invalid padding".into()));
            }
            result.truncate(result.len() - p);
        }
        if output_type == "Hex" {
            Ok(hex::encode(result).into_bytes())
        } else {
            Ok(result)
        }
    }
}

fn decrypt_gost<C>(key: &[u8], iv: &[u8], data: &[u8], mode: &str) -> Result<Vec<u8>, Failure>
where
    C: BlockDecrypt + KeyInit + BlockSizeUser + cipher::BlockCipher + BlockDecryptMut,
{
    let mut buffer = data.to_vec();
    match mode {
        "ECB" => {
            let cipher = C::new_from_slice(key)
                .map_err(|_| Failure::ProcessingError("Invalid key length".to_string()))?;
            for chunk in buffer.chunks_mut(C::block_size()) {
                if chunk.len() == C::block_size() {
                    cipher.decrypt_block(generic_array::GenericArray::from_mut_slice(chunk));
                }
            }
        }
        "CBC" => {
            // Requires cbc crate
            type CbcDecryptor<C> = cbc::Decryptor<C>;
            let mut cipher = CbcDecryptor::<C>::new_from_slices(key, iv)
                .map_err(|_| Failure::ProcessingError("Invalid key/IV length".to_string()))?;
            for chunk in buffer.chunks_mut(C::block_size()) {
                if chunk.len() == C::block_size() {
                    cipher.decrypt_block_mut(generic_array::GenericArray::from_mut_slice(chunk));
                }
            }
        }
        _ => {
            return Err(Failure::ProcessingError(format!(
                "Block mode {} not yet implemented for GOST",
                mode
            )));
        }
    }
    Ok(buffer)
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
            input_type: InputTypeChoice::V0,
            output_type: OutputTypeChoice::V1,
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
        super::apply("gost_decrypt", self, data, max, |input, args| {
            GOSTDecryptOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_decrypt",4460,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply GOST Decrypt to local data.",["互操作"],"726f7117e4bcf586","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\"}")}
