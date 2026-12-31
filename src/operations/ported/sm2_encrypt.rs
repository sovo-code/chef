// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SM2 Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};
use libsm::sm2::{encrypt::EncryptCtx, signature::SigCtx};

/// SM2 Encrypt operation
///
/// Encrypts a message utilizing the SM2 standard.
struct Sm2Encrypt;

impl Sm2Encrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Err(Failure::InvalidInput(
                "SM2 cannot encrypt an empty message".into(),
            ));
        }
        let public_key_x = Self::parse_public_key_component(args.first())?;
        let public_key_y = Self::parse_public_key_component(args.get(1))?;

        if public_key_x.is_empty() || public_key_y.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Public Key".to_string(),
                reason: "Both Public Key X and Y are required.".to_string(),
            });
        }

        if public_key_x.len() != 32 || public_key_y.len() != 32 {
            return Err(Failure::InvalidArgument {
                name: "Public Key".to_string(),
                reason: "Invalid Public Key - Ensure each component is 32 bytes in size (64 hex characters)".to_string(),
            });
        }

        let format = args.get(2).and_then(Param::as_str).unwrap_or("C1C3C2");
        if format != "C1C3C2" && format != "C1C2C3" {
            return Err(Failure::InvalidArgument {
                name: "Output Format".into(),
                reason: "Expected C1C3C2 or C1C2C3".into(),
            });
        }
        if args.get(3).and_then(Param::as_str).unwrap_or("sm2p256v1") != "sm2p256v1" {
            return Err(Failure::InvalidArgument {
                name: "Curve".into(),
                reason: "Only sm2p256v1 is supported".into(),
            });
        }
        let mut encoded = Vec::with_capacity(65);
        encoded.push(0x04);
        encoded.extend_from_slice(&public_key_x);
        encoded.extend_from_slice(&public_key_y);
        let public_key =
            SigCtx::new()
                .load_pubkey(&encoded)
                .map_err(|error| Failure::InvalidArgument {
                    name: "Public Key".into(),
                    reason: error.to_string(),
                })?;
        let mut ciphertext = EncryptCtx::new(input.len(), public_key)
            .encrypt(&input)
            .map_err(|error| Failure::ProcessingError(error.to_string()))?;
        // libsm uses SEC1's 0x04 uncompressed-point marker internally;
        // CyberChef's SM2 transport format serialises C1 as X || Y only.
        if ciphertext.first() != Some(&0x04) {
            return Err(Failure::ProcessingError(
                "SM2 library returned an invalid C1 point".into(),
            ));
        }
        ciphertext.remove(0);
        if format == "C1C3C2" {
            let c3 = ciphertext.split_off(ciphertext.len() - 32);
            let c2 = ciphertext.split_off(64);
            ciphertext.extend_from_slice(&c3);
            ciphertext.extend_from_slice(&c2);
        }
        Ok(hex::encode(ciphertext).into_bytes())
    }
}

impl Sm2Encrypt {
    fn parse_public_key_component(argument: Option<&Param>) -> Result<Vec<u8>, Failure> {
        let raw = argument.and_then(Param::as_str).unwrap_or_default();
        if raw.len() != 64 {
            return Err(Failure::InvalidInput(
                "Expected 32-byte hexadecimal coordinate".into(),
            ));
        }
        hex::decode(raw).map_err(|_| Failure::InvalidInput("Invalid coordinate".into()))
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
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
    public_key_x: String,
    public_key_y: String,
    output_format: OutputFormatChoice,
    curve: CurveChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            public_key_x: "".into(),
            public_key_y: "".into(),
            output_format: OutputFormatChoice::V0,
            curve: CurveChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sm2_encrypt", self, data, max, |input, args| {
            Sm2Encrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sm2_encrypt",4510,super::Bytes,super::Text).with_metadata(info!("crypto","Apply SM2 Encrypt to local data.",["互操作"],"Hello","text")).variable_output().with_sample_args("{\"public_key_x\":\"a4925d514dd7a93a2210df4993a8a53fbbf8d617d6db32f9f7b76c8fe5bdb999\",\"public_key_y\":\"e91d1254e9034f98d1db6a3b6d8221421a2b9e6a9c8303fdc4ab627edbccecf7\"}")}
