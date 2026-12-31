// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate ECDSA Key Pair operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Generate ECDSA Key Pair operation
struct GenerateECDSAKeyPairOp;

impl GenerateECDSAKeyPairOp {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let curve_name = args.first().and_then(|a| a.as_str()).unwrap_or("P-256");
        let output_format = args.get(1).and_then(|a| a.as_str()).unwrap_or("PEM");

        if curve_name == "P-256" {
            use p256::{
                SecretKey,
                elliptic_curve::rand_core::OsRng,
                pkcs8::{EncodePrivateKey, EncodePublicKey},
            };

            let secret_key = SecretKey::random(&mut OsRng);
            let public_key = secret_key.public_key();

            match output_format {
                "PEM" => {
                    let priv_pem = secret_key.to_pkcs8_pem(Default::default()).map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode private key: {}", e))
                    })?;
                    let pub_pem =
                        public_key
                            .to_public_key_pem(Default::default())
                            .map_err(|e| {
                                Failure::ProcessingError(format!(
                                    "Failed to encode public key: {}",
                                    e
                                ))
                            })?;
                    return Ok(format!("{}\n{}", pub_pem, priv_pem.as_str()).into_bytes());
                }
                "DER" => {
                    // For DER, CyberChef returns privKeyHex for some reason in DER mode?
                    // "result = keyPair.prvKeyObj.prvKeyHex;"
                    // Let's return hex of private key
                    return Ok(hex::encode(secret_key.to_bytes()).into_bytes());
                }
                _ => {}
            }
        }

        Err(Failure::InvalidArgument {
            name: if curve_name != "P-256" {
                "Elliptic Curve".to_string()
            } else {
                "Output Format".to_string()
            },
            reason: "the current implementation supports P-256 with PEM or DER output".to_string(),
        })
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EllipticCurveChoice {
    #[serde(rename = "P-256")]
    V0,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "PEM")]
    V0,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    elliptic_curve: EllipticCurveChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            elliptic_curve: EllipticCurveChoice::V0,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_ecdsa_key_pair", self, data, max, |input, args| {
            GenerateECDSAKeyPairOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_ecdsa_key_pair",4410,super::Bytes,super::Text).with_metadata(info!("crypto","Generate a P-256 key pair. Output includes the private key.",["互操作"],"Hello","text")).variable_output().with_sample_args("{}")}
