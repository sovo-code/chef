// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SM2 Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use libsm::sm2::{encrypt::DecryptCtx, signature::Seckey};

/// SM2 Decrypt operation
///
/// Decrypts a message utilizing the SM2 standard.
struct Sm2Decrypt;

impl Sm2Decrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let private_key_hex = args.first().and_then(|a| a.as_str()).unwrap_or("");

        if private_key_hex.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Private Key".to_string(),
                reason: "Private key is required.".to_string(),
            });
        }

        if private_key_hex.len() != 64 || private_key_hex.bytes().all(|b| b == b'0') {
            return Err(Failure::InvalidArgument {
                name: "Private Key".to_string(),
                reason:
                    "Input private key must be in hex; and should be 32 bytes (64 hex characters)"
                        .to_string(),
            });
        }

        let format = args.get(1).and_then(Param::as_str).unwrap_or("C1C3C2");
        if format != "C1C3C2" && format != "C1C2C3" {
            return Err(Failure::InvalidArgument {
                name: "Input Format".into(),
                reason: "Expected C1C3C2 or C1C2C3".into(),
            });
        }
        if args.get(2).and_then(Param::as_str).unwrap_or("sm2p256v1") != "sm2p256v1" {
            return Err(Failure::InvalidArgument {
                name: "Curve".into(),
                reason: "Only sm2p256v1 is supported".into(),
            });
        }
        let encoded = std::str::from_utf8(&input)
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;
        let mut ciphertext = hex::decode(encoded.trim())
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;
        if ciphertext.len() <= 96 {
            return Err(Failure::InvalidInput(
                "SM2 ciphertext must contain C1, C2, and C3".into(),
            ));
        }
        if format == "C1C3C2" {
            let c2 = ciphertext.split_off(96);
            let c3 = ciphertext.split_off(64);
            ciphertext.extend_from_slice(&c2);
            ciphertext.extend_from_slice(&c3);
        }
        let message_length = ciphertext.len() - 96;
        ciphertext.insert(0, 0x04);
        let private_key =
            Seckey::from_bytes_be(&hex::decode(private_key_hex).map_err(|error| {
                Failure::InvalidArgument {
                    name: "Private Key".into(),
                    reason: error.to_string(),
                }
            })?);
        DecryptCtx::new(message_length, private_key)
            .decrypt(&ciphertext)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "C1C3C2")]
    V0,
    #[serde(rename = "C1C2C3")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum CurveChoice {
    #[serde(rename = "sm2p256v1")]
    V0,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    private_key: String,
    input_format: InputFormatChoice,
    curve: CurveChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            private_key: "".into(),
            input_format: InputFormatChoice::V0,
            curve: CurveChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sm2_decrypt", self, data, max, |input, args| {
            Sm2Decrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sm2_decrypt",4520,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply SM2 Decrypt to local data.",["互操作"],"50c86b59be4bc9dda5c9768c27a917ee507a95d42ad229755e697e7304298c73851af707afc865f632ec0ec08fdb2ff0f803f13c9e68254b855552518e3874e284aae4e195f94a4815206bd4376727784c40fa0943e7ff7a1f5ea3a7bf9a70f03abedf3b80","text")).with_sample_args("{\"private_key\":\"66d0e5235ece53b0a7e6be6837a3ccf5f217877a43ba6c66e91db68925ad5d75\"}")}
