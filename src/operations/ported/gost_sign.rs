// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Sign operation.
 * -----------------------------------------------------------------------------
 */

use cipher::{BlockCipher, BlockEncrypt, BlockSizeUser, KeyInit};
use kuznyechik::Kuznyechik;
use magma::Magma;

use super::gost_mac::gost_cmac;
use super::{Failure, Param};

/// GOST Sign operation
pub(super) struct GostSign;

impl GostSign {
    pub(super) fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = Self::parse_arg_bytes(args.first())?;
        let iv = Self::parse_arg_bytes(args.get(1))?;
        let input_type = args.get(2).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Hex");
        let algorithm = args
            .get(4)
            .and_then(|a| a.as_str())
            .unwrap_or("GOST 28147 (1989)");
        let mac_length_bits = args.get(6).and_then(Param::as_usize).unwrap_or(32);
        if !mac_length_bits.is_multiple_of(8) {
            return Err(Failure::InvalidInput("MAC must be byte-aligned".into()));
        }
        let mac_length = mac_length_bits / 8;

        let input_bytes = if input_type == "Hex" {
            hex::decode(&input).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };

        if input_bytes.is_empty() {
            return Err(Failure::InvalidInput(
                "MAC requires a nonempty message".into(),
            ));
        }
        let result = match algorithm {
            "GOST 28147 (1989)" | "GOST R 34.12 (Magma, 2015)" => {
                if key.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "Key must be 32 bytes".to_string(),
                    });
                }
                self.calculate_mac::<Magma>(&key, &iv, &input_bytes, mac_length)?
            }
            "GOST R 34.12 (Kuznyechik, 2015)" => {
                if key.len() != 32 {
                    return Err(Failure::InvalidArgument {
                        name: "Key".to_string(),
                        reason: "Key must be 32 bytes".to_string(),
                    });
                }
                self.calculate_mac::<Kuznyechik>(&key, &iv, &input_bytes, mac_length)?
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

impl GostSign {
    fn parse_arg_bytes(arg: Option<&Param>) -> Result<Vec<u8>, Failure> {
        arg.map(super::key_bytes)
            .transpose()
            .map(Option::unwrap_or_default)
    }

    /// Computes the GOST R 34.13-2015 MAC of `input` under `key`, with `iv`
    /// as the initial register (defaults to an all-zero block, matching the
    /// reference implementation). See `gost_mac` for the algorithm this is
    /// ported from and its documented divergence from the original GOST
    /// 28147-89 round-reduced "imitovstavka" construction.
    fn calculate_mac<C>(
        &self,
        key: &[u8],
        iv: &[u8],
        input: &[u8],
        mac_length: usize,
    ) -> Result<Vec<u8>, Failure>
    where
        C: BlockCipher + BlockSizeUser + KeyInit + BlockEncrypt,
    {
        let block_size = C::block_size();
        if !iv.is_empty() && iv.len() != block_size {
            return Err(Failure::InvalidArgument {
                name: "IV".to_string(),
                reason: format!("IV must be {} bytes", block_size),
            });
        }
        let iv_opt = if iv.is_empty() { None } else { Some(iv) };
        let mut mac = gost_cmac::<C>(key, iv_opt, input);
        mac.truncate(mac_length.min(mac.len()));
        Ok(mac)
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
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    iv: String,
    input_type: InputTypeChoice,
    output_type: OutputTypeChoice,
    algorithm: AlgorithmChoice,
    sbox: SboxChoice,
    #[schemars(range(min = 32, max = 64))]
    mac_length: i64,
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
            mac_length: 32,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(32..=64).contains(&self.mac_length) {
            return Err(super::invalid("mac_length outside 32..64"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_sign", self, data, max, |input, args| {
            GostSign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_sign",4490,super::Bytes,super::Bytes).with_metadata(info!("crypto","Compute a GOST block cipher message authentication code.",["互操作"],"Hello","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\"}")}
