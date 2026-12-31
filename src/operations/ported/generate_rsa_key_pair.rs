// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate RSA Key Pair operation.
 * -----------------------------------------------------------------------------
 */

use openssl::rsa::Rsa;
use serde_json::json;

use super::{Failure, Param};

/// Generate RSA Key Pair operation
struct GenerateRSAKeyPair;

impl GenerateRSAKeyPair {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_length = args[0].as_usize().unwrap_or(2048);
        let output_format = args.get(1).and_then(|v| v.as_str()).unwrap_or("PEM");

        let private_key = Rsa::generate(key_length as u32)
            .map_err(|e| Failure::ProcessingError(format!("Key generation failed: {}", e)))?;
        match output_format {
            "PEM" => {
                let priv_pem = private_key.private_key_to_pem().map_err(|e| {
                    Failure::ProcessingError(format!("Failed to encode private key to PEM: {}", e))
                })?;
                let pub_pem = private_key.public_key_to_pem_pkcs1().map_err(|e| {
                    Failure::ProcessingError(format!("Failed to encode public key to PEM: {}", e))
                })?;

                let result = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&pub_pem),
                    String::from_utf8_lossy(&priv_pem)
                );
                Ok(result.into_bytes())
            }
            "JSON" => {
                // node-forge like JSON
                let n = private_key
                    .n()
                    .to_hex_str()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode RSA component: {e}"))
                    })?
                    .to_string();
                let e = private_key
                    .e()
                    .to_hex_str()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode RSA component: {e}"))
                    })?
                    .to_string();
                let d = private_key
                    .d()
                    .to_hex_str()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode RSA component: {e}"))
                    })?
                    .to_string();
                let p = private_key
                    .p()
                    .ok_or_else(|| {
                        Failure::ProcessingError("Generated RSA key is missing p".to_string())
                    })?
                    .to_hex_str()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode RSA component: {e}"))
                    })?
                    .to_string();
                let q = private_key
                    .q()
                    .ok_or_else(|| {
                        Failure::ProcessingError("Generated RSA key is missing q".to_string())
                    })?
                    .to_hex_str()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode RSA component: {e}"))
                    })?
                    .to_string();

                let json_res = json!({
                    "publicKey": {
                        "n": n,
                        "e": e
                    },
                    "privateKey": {
                        "n": n,
                        "e": e,
                        "d": d,
                        "p": p,
                        "q": q
                    }
                });
                Ok(serde_json::to_string_pretty(&json_res)
                    .unwrap()
                    .into_bytes())
            }
            "DER" => {
                let priv_der = private_key.private_key_to_der().map_err(|e| {
                    Failure::ProcessingError(format!("Failed to encode private key to DER: {}", e))
                })?;
                Ok(priv_der)
            }
            _ => Err(Failure::InvalidArgument {
                name: "Output Format".to_string(),
                reason: "Invalid format".to_string(),
            }),
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "PEM")]
    V0,
    #[serde(rename = "JSON")]
    V1,
    #[serde(rename = "DER")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 2048, max = 4096))]
    rsa_key_length: i64,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rsa_key_length: 2048,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(2048..=4096).contains(&self.rsa_key_length) {
            return Err(super::invalid("rsa_key_length outside 2048..4096"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_rsa_key_pair", self, data, max, |input, args| {
            GenerateRSAKeyPair.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_rsa_key_pair",4530,super::Bytes,super::Bytes).with_metadata(info!("crypto","Generate RSA Key Pair with OpenSSL.",["互操作"],"Hello","text")).variable_output()}
