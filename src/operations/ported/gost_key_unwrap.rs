// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Key Unwrap operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use generic_array::GenericArray;
use kuznyechik::Kuznyechik;
use magma::Magma;
use subtle::ConstantTimeEq;

use super::gost_mac::{diversify_kek_64, gost_cmac};

/// GOST Key Unwrap operation
struct GOSTKeyUnwrapOp;

impl GOSTKeyUnwrapOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let kek = parse_arg_bytes(args.first())?;
        let ukm = parse_arg_bytes(args.get(1))?;
        let input_type = args.get(2).and_then(Param::as_str).unwrap_or("Hex");
        let output_type = args.get(3).and_then(Param::as_str).unwrap_or("Raw");
        let algorithm = args
            .get(4)
            .and_then(Param::as_str)
            .unwrap_or("GOST R 34.12 (Magma, 2015)");
        let key_wrapping = args.get(6).and_then(Param::as_str).unwrap_or("NO");
        if kek.len() != 32 {
            return Err(Failure::InvalidArgument {
                name: "Key".into(),
                reason: "KEK must be 32 bytes".into(),
            });
        }
        let wrapped = if input_type == "Hex" {
            hex::decode(&input).map_err(|error| Failure::InvalidInput(error.to_string()))?
        } else {
            input
        };
        let result = match algorithm {
            "GOST 28147 (1989)" | "GOST R 34.12 (Magma, 2015)" => {
                unwrap::<Magma>(&kek, &ukm, &wrapped, key_wrapping)?
            }
            "GOST R 34.12 (Kuznyechik, 2015)" => {
                unwrap::<Kuznyechik>(&kek, &ukm, &wrapped, key_wrapping)?
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Algorithm".into(),
                    reason: format!("Unsupported algorithm: {algorithm}"),
                });
            }
        };
        if output_type == "Hex" {
            Ok(hex::encode(result).into_bytes())
        } else {
            Ok(result)
        }
    }
}

fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
    arg.map(super::key_bytes)
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Inverse of `GostKeyWrap::wrap`: see that function's docs and the module
/// docs in `gost_mac` for the reference this is ported from.
fn unwrap<C>(kek: &[u8], ukm: &[u8], wrapped: &[u8], key_wrapping: &str) -> Result<Vec<u8>, Failure>
where
    C: BlockCipher + BlockSizeUser + KeyInit + BlockEncrypt + BlockDecrypt,
{
    let block_size = C::block_size();
    let mac_size = block_size / 2;
    if wrapped.len() <= mac_size || !(wrapped.len() - mac_size).is_multiple_of(block_size) {
        return Err(Failure::InvalidInput(format!(
            "Wrapped key must contain whole {block_size}-byte blocks followed by a {mac_size}-byte MAC"
        )));
    }
    if ukm.len() != block_size {
        return Err(Failure::InvalidArgument {
            name: "User Key Material".to_string(),
            reason: format!("UKM must be {block_size} bytes for this algorithm"),
        });
    }

    let dek: Vec<u8> = match key_wrapping {
        "NO" | "" => kek.to_vec(),
        "CP" => diversify_kek_64::<C>(kek, ukm)?,
        "SC" => {
            return Err(Failure::InvalidArgument {
                name: "Key wrapping".to_string(),
                reason: "SC (SignalCom) key wrapping is not implemented".to_string(),
            });
        }
        other => {
            return Err(Failure::InvalidArgument {
                name: "Key wrapping".to_string(),
                reason: format!("Unsupported key wrapping mode: {other}"),
            });
        }
    };

    let split = wrapped.len() - mac_size;
    let (encrypted, expected_mac) = wrapped.split_at(split);
    let cipher = C::new(GenericArray::from_slice(&dek));
    let mut cek = Vec::with_capacity(encrypted.len());
    for chunk in encrypted.chunks_exact(block_size) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        cek.extend_from_slice(&block);
    }

    let mac = gost_cmac::<C>(&dek, Some(ukm), &cek);
    if !bool::from(mac[..mac_size].ct_eq(expected_mac)) {
        return Err(Failure::ProcessingError(
            "GOST wrapped-key MAC verification failed".into(),
        ));
    }
    Ok(cek)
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
enum KeyWrappingChoice {
    #[serde(rename = "NO")]
    V0,
    #[serde(rename = "CP")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    user_key_material: String,
    input_type: InputTypeChoice,
    output_type: OutputTypeChoice,
    algorithm: AlgorithmChoice,
    sbox: SboxChoice,
    key_wrapping: KeyWrappingChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            user_key_material: "".into(),
            input_type: InputTypeChoice::V0,
            output_type: OutputTypeChoice::V1,
            algorithm: AlgorithmChoice::V0,
            sbox: SboxChoice::V0,
            key_wrapping: KeyWrappingChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_key_unwrap", self, data, max, |input, args| {
            GOSTKeyUnwrapOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_key_unwrap",4480,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply GOST Key Unwrap to local data.",["互操作"],"1cece5cb3094d664e30fe1e5ca9e7c1790d7faa6","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"user_key_material\":\"12345678\"}")}
