// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the GOST Verify operation.
 * -----------------------------------------------------------------------------
 */

use super::gost_sign::GostSign;
use super::{Failure, Param};
use subtle::ConstantTimeEq;

/// GOST Verify operation
struct GOSTVerifyOp;

impl GOSTVerifyOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let mac_value = args.get(2).and_then(Param::as_str).unwrap_or("");
        let mac = decode_mac(mac_value)?;
        if mac.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "MAC".into(),
                reason: "MAC must not be empty".into(),
            });
        }
        let algorithm = args
            .get(4)
            .and_then(Param::as_str)
            .unwrap_or("GOST R 34.12 (Magma, 2015)");
        if !(4..=8).contains(&mac.len()) {
            return Err(Failure::InvalidInput("Expected 4-8 MAC bytes".into()));
        }
        let calculated = GostSign.transform(
            input,
            &[
                Param(args[0].0.clone()),
                Param(args[1].0.clone()),
                Param(args[3].0.clone()),
                Param("Raw".into()),
                Param(algorithm.into()),
                Param(args[5].0.clone()),
                Param((mac.len() * 8).into()),
            ],
        )?;
        let verified = bool::from(calculated.as_slice().ct_eq(mac.as_slice()));
        Ok(verified.to_string().into_bytes())
    }
}

fn decode_mac(value: &str) -> Result<Vec<u8>, Failure> {
    let hex_value = value.strip_prefix("0x").unwrap_or(value);
    if hex_value.len() % 2 == 0 && hex_value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex::decode(hex_value).map_err(|error| Failure::InvalidArgument {
            name: "MAC".into(),
            reason: error.to_string(),
        })
    } else {
        Ok(value.as_bytes().to_vec())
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
    mac: String,
    input_type: InputTypeChoice,
    algorithm: AlgorithmChoice,
    sbox: SboxChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            iv: "".into(),
            mac: "".into(),
            input_type: InputTypeChoice::V1,
            algorithm: AlgorithmChoice::V0,
            sbox: SboxChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("gost_verify", self, data, max, |input, args| {
            GOSTVerifyOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("gost_verify",4500,super::Bytes,super::Text).with_metadata(info!("crypto","Compare a GOST block cipher MAC with an expected hex tag.",["互操作"],"Hello","text")).with_sample_args("{\"key\":\"0123456789abcdef0123456789abcdef\",\"mac\":\"438f4bfb\"}")}
