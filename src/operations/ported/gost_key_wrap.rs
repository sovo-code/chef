// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Key Wrap operation.
 * -----------------------------------------------------------------------------
 */

use cipher::{BlockCipher, BlockEncrypt, BlockSizeUser, KeyInit};
use generic_array::GenericArray;
use kuznyechik::Kuznyechik;
use magma::Magma;

use super::gost_mac::{diversify_kek_64, gost_cmac};
use super::{Failure, Param};

/// GOST Key Wrap operation
struct GostKeyWrap;

impl GostKeyWrap {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let kek = Self::parse_arg_bytes(args.first())?;
        let ukm = Self::parse_arg_bytes(args.get(1))?;
        let input_type = args.get(2).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let algorithm = args
            .get(4)
            .and_then(|a| a.as_str())
            .unwrap_or("GOST 28147 (1989)");
        let key_wrapping = args.get(6).and_then(|a| a.as_str()).unwrap_or("NO");

        let input_bytes = if input_type == "Hex" {
            hex::decode(&input).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };

        let result = match algorithm {
            "GOST 28147 (1989)" | "GOST R 34.12 (Magma, 2015)" => {
                if kek.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "KEK must be 32 bytes".to_string(),
                    });
                }
                self.wrap::<Magma>(&kek, &ukm, &input_bytes, key_wrapping)?
            }
            "GOST R 34.12 (Kuznyechik, 2015)" => {
                if kek.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "KEK must be 32 bytes".to_string(),
                    });
                }
                self.wrap::<Kuznyechik>(&kek, &ukm, &input_bytes, key_wrapping)?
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

impl GostKeyWrap {
    fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// Wraps `cek` under `kek`, following RFC 4357 section 6.1 (`key_wrapping
    /// == "NO"`) or section 6.3 (`key_wrapping == "CP"`, CryptoPro key
    /// diversification). The wrapped output is `CEK_ENC || CEK_MAC`, matching
    /// the reference implementation (UKM is a required side parameter, not
    /// embedded in the returned bytes — see the module-level docs in
    /// `gost_mac`).
    fn wrap<C>(
        &self,
        kek: &[u8],
        ukm: &[u8],
        cek: &[u8],
        key_wrapping: &str,
    ) -> Result<Vec<u8>, Failure>
    where
        C: BlockCipher + BlockSizeUser + KeyInit + BlockEncrypt,
    {
        let block_size = C::block_size();
        if cek.is_empty() || !cek.len().is_multiple_of(block_size) {
            return Err(Failure::InvalidInput(format!(
                "Content-encryption key must be a non-empty multiple of {block_size} bytes"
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

        let cipher = C::new(GenericArray::from_slice(&dek));
        let mut encrypted_cek = Vec::with_capacity(cek.len());
        for chunk in cek.chunks(block_size) {
            let mut block = GenericArray::clone_from_slice(chunk);
            cipher.encrypt_block(&mut block);
            encrypted_cek.extend_from_slice(block.as_slice());
        }

        let mac = gost_cmac::<C>(&dek, Some(ukm), cek);

        let mut result = encrypted_cek;
        result.extend_from_slice(&mac[..block_size / 2]);
        Ok(result)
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
            input_type: InputTypeChoice::V1,
            output_type: OutputTypeChoice::V0,
            algorithm: AlgorithmChoice::V0,
            sbox: SboxChoice::V0,
            key_wrapping: KeyWrappingChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_key_wrap", self, data, max, |input, args| {
            GostKeyWrap.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_key_wrap",4470,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply GOST Key Wrap to local data.",["互操作"],"0123456789abcdef","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"user_key_material\":\"12345678\"}")}
