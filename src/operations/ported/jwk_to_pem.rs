// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the JWK to PEM operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::{
    bn::{BigNum, BigNumContext},
    pkey::PKey,
    rsa::Rsa,
};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use serde_json::Value;

use super::{Failure, Param};

/// JWK to PEM operation
struct JWKToPem;

impl JWKToPem {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let input_json: Value = serde_json::from_str(&input_str)
            .map_err(|e| Failure::InvalidInput(format!("Invalid JSON: {}", e)))?;

        let keys = if let Some(keys_array) = input_json.as_array() {
            keys_array.clone()
        } else if let Some(keys_field) = input_json.get("keys").and_then(|v| v.as_array()) {
            keys_field.clone()
        } else if input_json.is_object() {
            vec![input_json]
        } else {
            return Err(Failure::InvalidInput(
                "Input is not a JSON Web Key".to_string(),
            ));
        };

        let mut output = String::new();
        for jwk in keys {
            let kty = jwk
                .get("kty")
                .and_then(|v| v.as_str())
                .ok_or_else(|| Failure::ProcessingError("Invalid JWK: missing kty".to_string()))?;

            match kty {
                "RSA" => {
                    let n_b64 = jwk
                        .get("n")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| Failure::ProcessingError("RSA JWK missing n".to_string()))?;
                    let e_b64 = jwk
                        .get("e")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| Failure::ProcessingError("RSA JWK missing e".to_string()))?;

                    let n = BigNum::from_slice(&URL_SAFE_NO_PAD.decode(n_b64).map_err(|_| {
                        Failure::ProcessingError("Invalid base64 in n".to_string())
                    })?)
                    .map_err(|e| Failure::ProcessingError(format!("Invalid RSA modulus: {e}")))?;
                    let e = BigNum::from_slice(&URL_SAFE_NO_PAD.decode(e_b64).map_err(|_| {
                        Failure::ProcessingError("Invalid base64 in e".to_string())
                    })?)
                    .map_err(|e| Failure::ProcessingError(format!("Invalid RSA exponent: {e}")))?;

                    if let Some(d_b64) = jwk.get("d").and_then(|v| v.as_str()) {
                        // Private key
                        let d =
                            BigNum::from_slice(&URL_SAFE_NO_PAD.decode(d_b64).map_err(|_| {
                                Failure::ProcessingError("Invalid base64 in d".to_string())
                            })?)
                            .map_err(|e| {
                                Failure::ProcessingError(format!(
                                    "Invalid RSA private exponent: {e}"
                                ))
                            })?;
                        let p_b64 = jwk.get("p").and_then(|v| v.as_str()).ok_or_else(|| {
                            Failure::ProcessingError("RSA private JWK missing p".to_string())
                        })?;
                        let q_b64 = jwk.get("q").and_then(|v| v.as_str()).ok_or_else(|| {
                            Failure::ProcessingError("RSA private JWK missing q".to_string())
                        })?;
                        let p =
                            BigNum::from_slice(&URL_SAFE_NO_PAD.decode(p_b64).map_err(|_| {
                                Failure::ProcessingError("Invalid base64 in p".to_string())
                            })?)
                            .map_err(|e| {
                                Failure::ProcessingError(format!("Invalid RSA prime: {e}"))
                            })?;
                        let q =
                            BigNum::from_slice(&URL_SAFE_NO_PAD.decode(q_b64).map_err(|_| {
                                Failure::ProcessingError("Invalid base64 in q".to_string())
                            })?)
                            .map_err(|e| {
                                Failure::ProcessingError(format!("Invalid RSA prime: {e}"))
                            })?;

                        if n.num_bits() > 16384
                            || p.num_bits() > 16384
                            || q.num_bits() > 16384
                            || d.num_bits() > 16384
                        {
                            return Err(Failure::InvalidInput("Oversize RSA key".into()));
                        }
                        let mut context = BigNumContext::new().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let mut p_minus_one = p.to_owned().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        p_minus_one.sub_word(1).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let mut q_minus_one = q.to_owned().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        q_minus_one.sub_word(1).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let mut dmp1 = BigNum::new().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        dmp1.nnmod(&d, &p_minus_one, &mut context).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let mut dmq1 = BigNum::new().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        dmq1.nnmod(&d, &q_minus_one, &mut context).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let mut iqmp = BigNum::new().map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        iqmp.mod_inverse(&q, &p, &mut context).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        let priv_key = Rsa::from_private_components(
                            n, e, d, p, q, dmp1, dmq1, iqmp,
                        )
                        .map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {e}"))
                        })?;
                        if !priv_key.check_key().unwrap_or(false) {
                            return Err(Failure::InvalidInput("Invalid RSA private key".into()));
                        }
                        for (key, value) in [
                            ("dp", priv_key.dmp1()),
                            ("dq", priv_key.dmq1()),
                            ("qi", priv_key.iqmp()),
                        ] {
                            if let Some(field) = jwk.get(key)
                                && field.as_str()
                                    != value.map(|v| URL_SAFE_NO_PAD.encode(v.to_vec())).as_deref()
                            {
                                return Err(Failure::InvalidInput(
                                    "Inconsistent RSA CRT parameters".into(),
                                ));
                            }
                        }
                        output.push_str(&String::from_utf8_lossy(
                            &PKey::from_rsa(priv_key)
                                .map_err(|e| {
                                    Failure::ProcessingError(format!("Failed to encode PEM: {e}"))
                                })?
                                .private_key_to_pem_pkcs8()
                                .map_err(|e| {
                                    Failure::ProcessingError(format!("Failed to encode PEM: {}", e))
                                })?,
                        ));
                    } else {
                        // Public key
                        let pub_key = Rsa::from_public_components(n, e).map_err(|e| {
                            Failure::ProcessingError(format!("Invalid RSA key components: {}", e))
                        })?;
                        output.push_str(&String::from_utf8_lossy(
                            &PKey::from_rsa(pub_key)
                                .map_err(|e| {
                                    Failure::ProcessingError(format!("Failed to encode PEM: {e}"))
                                })?
                                .public_key_to_pem()
                                .map_err(|e| {
                                    Failure::ProcessingError(format!("Failed to encode PEM: {}", e))
                                })?,
                        ));
                    }
                }
                "EC" => {
                    let crv = jwk.get("crv").and_then(|v| v.as_str()).ok_or_else(|| {
                        Failure::ProcessingError("EC JWK missing crv".to_string())
                    })?;
                    let x_b64 = jwk
                        .get("x")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| Failure::ProcessingError("EC JWK missing x".to_string()))?;
                    let y_b64 = jwk
                        .get("y")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| Failure::ProcessingError("EC JWK missing y".to_string()))?;

                    let x = URL_SAFE_NO_PAD
                        .decode(x_b64)
                        .map_err(|_| Failure::ProcessingError("Invalid base64 in x".to_string()))?;
                    let y = URL_SAFE_NO_PAD
                        .decode(y_b64)
                        .map_err(|_| Failure::ProcessingError("Invalid base64 in y".to_string()))?;

                    match crv {
                        "P-256" => {
                            if let Some(d_b64) = jwk.get("d").and_then(|v| v.as_str()) {
                                let d = URL_SAFE_NO_PAD.decode(d_b64).map_err(|_| {
                                    Failure::ProcessingError("Invalid base64 in d".to_string())
                                })?;
                                let priv_key = p256::SecretKey::from_slice(&d).map_err(|e| {
                                    Failure::ProcessingError(format!(
                                        "Invalid P-256 secret key: {}",
                                        e
                                    ))
                                })?;
                                output.push_str(
                                    priv_key
                                        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
                                        .map_err(|e| {
                                            Failure::ProcessingError(format!(
                                                "Failed to encode PEM: {}",
                                                e
                                            ))
                                        })?
                                        .as_ref(),
                                );
                            } else {
                                let mut encoded = vec![0x04];
                                encoded.extend_from_slice(&x);
                                encoded.extend_from_slice(&y);
                                let pub_key =
                                    p256::PublicKey::from_sec1_bytes(&encoded).map_err(|e| {
                                        Failure::ProcessingError(format!(
                                            "Invalid P-256 public key: {}",
                                            e
                                        ))
                                    })?;
                                output.push_str(
                                    pub_key
                                        .to_public_key_pem(p256::pkcs8::LineEnding::LF)
                                        .map_err(|e| {
                                            Failure::ProcessingError(format!(
                                                "Failed to encode PEM: {}",
                                                e
                                            ))
                                        })?
                                        .as_ref(),
                                );
                            }
                        }
                        "secp256k1" => {
                            if let Some(d_b64) = jwk.get("d").and_then(|v| v.as_str()) {
                                let d = URL_SAFE_NO_PAD.decode(d_b64).map_err(|_| {
                                    Failure::ProcessingError("Invalid base64 in d".to_string())
                                })?;
                                let priv_key = k256::SecretKey::from_slice(&d).map_err(|e| {
                                    Failure::ProcessingError(format!(
                                        "Invalid secp256k1 secret key: {}",
                                        e
                                    ))
                                })?;
                                output.push_str(
                                    priv_key
                                        .to_pkcs8_pem(k256::pkcs8::LineEnding::LF)
                                        .map_err(|e| {
                                            Failure::ProcessingError(format!(
                                                "Failed to encode PEM: {}",
                                                e
                                            ))
                                        })?
                                        .as_ref(),
                                );
                            } else {
                                let mut encoded = vec![0x04];
                                encoded.extend_from_slice(&x);
                                encoded.extend_from_slice(&y);
                                let pub_key =
                                    k256::PublicKey::from_sec1_bytes(&encoded).map_err(|e| {
                                        Failure::ProcessingError(format!(
                                            "Invalid secp256k1 public key: {}",
                                            e
                                        ))
                                    })?;
                                output.push_str(
                                    pub_key
                                        .to_public_key_pem(k256::pkcs8::LineEnding::LF)
                                        .map_err(|e| {
                                            Failure::ProcessingError(format!(
                                                "Failed to encode PEM: {}",
                                                e
                                            ))
                                        })?
                                        .as_ref(),
                                );
                            }
                        }
                        _ => {
                            return Err(Failure::ProcessingError(format!(
                                "Unsupported EC curve: {}",
                                crv
                            )));
                        }
                    }
                }
                _ => {
                    return Err(Failure::ProcessingError(format!(
                        "Unsupported JWK key type '{}'",
                        kty
                    )));
                }
            }
        }

        if output.is_empty() {
            return Err(Failure::InvalidInput("No keys supplied".into()));
        }
        Ok(output.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jwk_to_pem", self, data, max, |input, args| {
            JWKToPem.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jwk_to_pem",4580,super::Bytes,super::Text).with_metadata(info!("format","Convert RSA or EC JSON Web Keys to PEM.",["互操作"],"{\"kty\": \"RSA\", \"n\": \"54lY-ZXt1qgYJUHGVA_pcJV22Xk-1DGVUjURjTOr8E1rYJiJ3yazk41KZbZ3cQ58mn4z681IL48xOJ1fgVIc2rSXh_HfzBchFn8o70ibxv3VSeK7QfYPF2VhIM94hT6hUQ-N6sKFkyzcNHj_ROSdWfiPnkdO39-c9I_Bsb13OeJavxaeX70suABMKFLHZyCQI2v9-pYEo5ZL3UmnEvHT5oAcZVF56_EtlO9OZq4uW6Mutsc2Fn2wuLNWHMrqQ9T45mUw5r0J67ql8hzI1oP9EWm3sa_DItpw3-EJzy5mhyyGgT8-L6cdp331EcuprsoGixSnoVqOPUi63RMYh-AqRQ\", \"e\": \"AQAB\"}","text"))}
