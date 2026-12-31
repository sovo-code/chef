// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the ECDSA Verify operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose};
use k256::ecdsa::{Signature as K256Signature, VerifyingKey as K256VerifyingKey};
use p256::{
    ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey, signature::Verifier},
    pkcs8::DecodePublicKey,
};
use serde::Deserialize;

use super::{Failure, Param};

/// ECDSA Verify operation
struct ECDSAVerify;

#[derive(Deserialize)]
struct SignatureRS {
    r: String,
    s: String,
}

impl ECDSAVerify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?
            .trim()
            .to_string();

        let input_format = args.first().and_then(|v| v.as_str()).unwrap_or("Auto");
        let _md_algo = args.get(1).and_then(|v| v.as_str()).unwrap_or("SHA-256");
        let key_pem = args.get(2).and_then(|v| v.as_str()).unwrap_or("");
        let msg = args.get(3).and_then(|v| v.as_str()).unwrap_or("");
        let msg_format = args.get(4).and_then(|v| v.as_str()).unwrap_or("Raw");

        if key_pem.is_empty() || key_pem == "-----BEGIN PUBLIC KEY-----" {
            return Err(Failure::InvalidArgument {
                name: "ECDSA Public Key (PEM)".to_string(),
                reason: "Please enter a public key.".to_string(),
            });
        }

        let message_bytes = convert_to_bytes(msg, msg_format)?;
        let der_signature = convert_to_der(&input_str, input_format)?;

        // Try P-256
        if let Ok(verifying_key) = P256VerifyingKey::from_public_key_pem(key_pem) {
            let sig = P256Signature::from_der(&der_signature).map_err(|e| {
                Failure::InvalidInput(format!("Invalid signature for P-256: {}", e))
            })?;
            return if verifying_key.verify(&message_bytes, &sig).is_ok() {
                Ok("Verified OK".as_bytes().to_vec())
            } else {
                Ok("Verification Failure".as_bytes().to_vec())
            };
        }

        // Try secp256k1
        if let Ok(verifying_key) = K256VerifyingKey::from_public_key_pem(key_pem) {
            let sig = K256Signature::from_der(&der_signature).map_err(|e| {
                Failure::InvalidInput(format!("Invalid signature for secp256k1: {}", e))
            })?;
            return if verifying_key.verify(&message_bytes, &sig).is_ok() {
                Ok("Verified OK".as_bytes().to_vec())
            } else {
                Ok("Verification Failure".as_bytes().to_vec())
            };
        }

        Err(Failure::ProcessingError(
            "Unsupported key or curve. Currently only P-256 and secp256k1 are supported."
                .to_string(),
        ))
    }
}

fn convert_to_bytes(msg: &str, format: &str) -> Result<Vec<u8>, Failure> {
    match format {
        "Raw" => Ok(msg.as_bytes().to_vec()),
        "Hex" => hex::decode(msg).map_err(|e| Failure::InvalidArgument {
            name: "Message".to_string(),
            reason: format!("Invalid hex: {}", e),
        }),
        "Base64" => general_purpose::STANDARD
            .decode(msg)
            .map_err(|e| Failure::InvalidArgument {
                name: "Message".to_string(),
                reason: format!("Invalid base64: {}", e),
            }),
        _ => Err(Failure::InvalidArgument {
            name: "Message format".to_string(),
            reason: "Unsupported format".to_string(),
        }),
    }
}

fn convert_to_der(input: &str, format: &str) -> Result<Vec<u8>, Failure> {
    let mut detected_format = format;
    if format == "Auto" {
        if input.starts_with('{') {
            detected_format = "Raw JSON";
        } else if input.starts_with("30") && hex::decode(input).is_ok() {
            detected_format = "ASN.1 HEX";
        } else if hex::decode(input).is_ok() {
            detected_format = "P1363 HEX";
        } else {
            detected_format = "JSON Web Signature";
        }
    }

    let (r, s) = match detected_format {
        "ASN.1 HEX" => {
            let bytes = hex::decode(input)
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?;
            return Ok(bytes);
        }
        "P1363 HEX" => {
            let bytes = hex::decode(input)
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?;
            if bytes.len() != 64 {
                return Err(Failure::InvalidInput("Invalid P1363 length".to_string()));
            }
            let mid = bytes.len() / 2;
            (bytes[..mid].to_vec(), bytes[mid..].to_vec())
        }
        "JSON Web Signature" => {
            let bytes = general_purpose::URL_SAFE_NO_PAD
                .decode(input)
                .map_err(|e| Failure::InvalidInput(format!("Invalid JWS: {}", e)))?;
            if bytes.len() != 64 {
                return Err(Failure::InvalidInput("Invalid JWS length".to_string()));
            }
            let mid = bytes.len() / 2;
            (bytes[..mid].to_vec(), bytes[mid..].to_vec())
        }
        "Raw JSON" => {
            let sig_rs: SignatureRS = serde_json::from_str(input)
                .map_err(|e| Failure::InvalidInput(format!("Invalid JSON: {}", e)))?;
            (
                hex::decode(&sig_rs.r)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid R hex: {}", e)))?,
                hex::decode(&sig_rs.s)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid S hex: {}", e)))?,
            )
        }
        _ => {
            return Err(Failure::InvalidInput(
                "Unknown signature format".to_string(),
            ));
        }
    };

    encode_asn1_sig(&r, &s)
}

fn encode_asn1_sig(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Failure> {
    if r.is_empty() || s.is_empty() || r.len() > 32 || s.len() > 32 {
        return Err(Failure::InvalidInput(
            "Invalid signature component length".into(),
        ));
    }
    fn to_der_int(mut val: &[u8]) -> Vec<u8> {
        // Remove leading zeros
        while val.len() > 1 && val[0] == 0 {
            val = &val[1..];
        }
        let mut res = vec![0x02];
        if !val.is_empty() && val[0] & 0x80 != 0 {
            res.push((val.len() + 1) as u8);
            res.push(0x00);
            res.extend_from_slice(val);
        } else {
            res.push(val.len() as u8);
            res.extend_from_slice(val);
        }
        res
    }

    let r_der = to_der_int(r);
    let s_der = to_der_int(s);
    let mut der = vec![0x30];
    let len = r_der.len() + s_der.len();
    der.push(len as u8);
    der.extend(r_der);
    der.extend(s_der);
    Ok(der)
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "Auto")]
    V0,
    #[serde(rename = "ASN.1 HEX")]
    V1,
    #[serde(rename = "P1363 HEX")]
    V2,
    #[serde(rename = "Raw JSON")]
    V3,
    #[serde(rename = "JSON Web Signature")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum MessageDigestAlgorithmChoice {
    #[serde(rename = "SHA-256")]
    V0,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum MessageFormatChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
    #[serde(rename = "Base64")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    input_format: InputFormatChoice,
    message_digest_algorithm: MessageDigestAlgorithmChoice,
    ecdsa_public_key_pem: String,
    message: String,
    message_format: MessageFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            input_format: InputFormatChoice::V0,
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
            ecdsa_public_key_pem: "".into(),
            message: "".into(),
            message_format: MessageFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("ecdsa_verify", self, data, max, |input, args| {
            ECDSAVerify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ecdsa_verify",4430,super::Bytes,super::Text).with_metadata(info!("crypto","Apply ECDSA Verify to local data.",["互操作"],"3045022100fa8f82fcbf70a91a937069e68bddc0a7cc778a7024dcf486c4ad60df5213154902207fc4418cc89a67e62ecafccaac81604bab8d1f6c545bdcf7e4ec3832857cd2ac","text")).with_sample_args("{\"ecdsa_public_key_pem\":\"-----BEGIN PUBLIC KEY-----\\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEV9E69vrXKKrS39tmNVE0iWmmGIpu\\nA6jfAJ/34nIT2Xuku1zpLtvcb2/aFOXVQtSizvVyjVwPFiYN/EaBWjTZrQ==\\n-----END PUBLIC KEY-----\",\"message\":\"Hello\",\"input_format\":\"ASN.1 HEX\"}")}
