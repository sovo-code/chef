// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Hash operation.
 * -----------------------------------------------------------------------------
 */

use gost94::{Gost94CryptoPro, Gost94Test, digest::Digest as Gost94Digest};
use streebog::{Streebog256, Streebog512, digest::Digest as StreebogDigest};

use super::{Failure, Param};

/// GOST Hash operation
struct GostHash;

impl GostHash {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let algorithm = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("GOST 28147 (1994)");
        let digest_length = args
            .get(1)
            .and_then(Param::as_usize)
            .unwrap_or(256)
            .to_string();
        let sbox_name = args.get(2).and_then(|a| a.as_str()).unwrap_or("E-TEST");

        // An unrecognised algorithm must be rejected rather than silently
        // falling through to Streebog, which would return a digest from a
        // completely different hash function than the caller named.
        let result = match algorithm {
            "GOST 28147 (1994)" => match sbox_name.to_ascii_uppercase().as_str() {
                "E-TEST" | "D-TEST" | "TEST" => {
                    hex::encode(<Gost94Test as Gost94Digest>::digest(&input))
                }
                "CRYPTOPRO" | "D-A" => {
                    hex::encode(<Gost94CryptoPro as Gost94Digest>::digest(&input))
                }
                _ => {
                    return Err(Failure::InvalidArgument {
                        name: "sBox".to_string(),
                        reason: format!("unsupported GOST94 parameter set '{sbox_name}'"),
                    });
                }
            },
            "GOST R 34.11 (2012)" => match digest_length.as_str() {
                "256" => hex::encode(<Streebog256 as StreebogDigest>::digest(&input)),
                "512" => hex::encode(<Streebog512 as StreebogDigest>::digest(&input)),
                _ => {
                    return Err(Failure::InvalidArgument {
                        name: "Digest length".to_string(),
                        reason: "Invalid digest length for Streebog. Must be 256 or 512."
                            .to_string(),
                    });
                }
            },
            other => {
                return Err(Failure::InvalidArgument {
                    name: "Algorithm".to_string(),
                    reason: format!(
                        "unsupported GOST algorithm '{other}'; expected 'GOST 28147 (1994)' or 'GOST R 34.11 (2012)'"
                    ),
                });
            }
        };

        Ok(result.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum AlgorithmChoice {
    #[serde(rename = "GOST 28147 (1994)")]
    V0,
    #[serde(rename = "GOST R 34.11 (2012)")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum SboxChoice {
    #[serde(rename = "E-TEST")]
    V0,
    #[serde(rename = "D-TEST")]
    V1,
    #[serde(rename = "CryptoPro")]
    V2,
    #[serde(rename = "D-A")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    algorithm: AlgorithmChoice,
    #[schemars(range(min = 256, max = 512))]
    digest_length: i64,
    sbox: SboxChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            algorithm: AlgorithmChoice::V0,
            digest_length: 256,
            sbox: SboxChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(256..=512).contains(&self.digest_length) {
            return Err(super::invalid("digest_length outside 256..512"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_hash", self, data, max, |input, args| {
            GostHash.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_hash",4090,super::Bytes,super::Text).with_metadata(info!("hash","Apply GOST Hash to local input.",["校验"],"ABC","text")).with_sample_args("{}")}
