// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the ECDSA Sign operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose};
use k256::ecdsa::{Signature as K256Signature, SigningKey as K256SigningKey};
use p256::{
    ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use serde::Serialize;

use super::{Failure, Param};

/// ECDSA Sign operation
struct ECDSASign;

#[derive(Serialize)]
struct SignatureRS {
    r: String,
    s: String,
}

impl ECDSASign {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_pem = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let _md_algo = args.get(1).and_then(|v| v.as_str()).unwrap_or("SHA-256");
        let output_format = args.get(2).and_then(|v| v.as_str()).unwrap_or("ASN.1 HEX");

        if key_pem.is_empty() || key_pem == "-----BEGIN EC PRIVATE KEY-----" {
            return Err(Failure::InvalidArgument {
                name: "ECDSA Private Key (PEM)".to_string(),
                reason: "Please enter a private key.".to_string(),
            });
        }

        // Try to parse the key for P-256
        if let Ok(signing_key) = P256SigningKey::from_pkcs8_pem(key_pem) {
            let sig: P256Signature = signing_key.sign(&input);
            return format_signature(sig.to_der().as_bytes(), output_format);
        }

        // Try to parse the key for secp256k1
        if let Ok(signing_key) = K256SigningKey::from_pkcs8_pem(key_pem) {
            let sig: K256Signature = signing_key.sign(&input);
            return format_signature(sig.to_der().as_bytes(), output_format);
        }

        // CyberChef supports more curves and hash algorithms.
        // For simplicity, we currently support P-256 and secp256k1 with their default hashes.
        // More complex hash dispatch would be needed for full compatibility.

        Err(Failure::ProcessingError(
            "Unsupported key or curve. Currently only P-256 and secp256k1 are supported."
                .to_string(),
        ))
    }
}

fn format_signature(der_bytes: &[u8], format: &str) -> Result<Vec<u8>, Failure> {
    match format {
        "ASN.1 HEX" => Ok(hex::encode(der_bytes).into_bytes()),
        "P1363 HEX" => {
            let (r, s) = decode_asn1_sig(der_bytes)?;
            let mut out = r;
            out.extend_from_slice(&s);
            Ok(hex::encode(out).into_bytes())
        }
        "JSON Web Signature" => {
            let (r, s) = decode_asn1_sig(der_bytes)?;
            let mut out = r;
            out.extend_from_slice(&s);
            Ok(general_purpose::URL_SAFE_NO_PAD.encode(out).into_bytes())
        }
        "Raw JSON" => {
            let (r, s) = decode_asn1_sig(der_bytes)?;
            let sig_rs = SignatureRS {
                r: hex::encode(r),
                s: hex::encode(s),
            };
            serde_json::to_vec(&sig_rs).map_err(|e| Failure::ProcessingError(e.to_string()))
        }
        _ => Err(Failure::InvalidArgument {
            name: "Output Format".to_string(),
            reason: "Unsupported format".to_string(),
        }),
    }
}

fn decode_asn1_sig(der_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    use der::{Decode, asn1::Uint};
    let sequence = der::asn1::SequenceOf::<Uint, 2>::from_der(der_bytes)
        .map_err(|e| Failure::InvalidInput(format!("Invalid ASN.1 DER: {}", e)))?;

    let num = |i| {
        let bytes = sequence
            .get(i)
            .ok_or_else(|| Failure::InvalidInput("Missing signature component".into()))?
            .as_bytes();
        if bytes.len() > 32 {
            return Err(Failure::InvalidInput(
                "Oversized signature component".into(),
            ));
        }
        let mut out = vec![0; 32];
        out[32 - bytes.len()..].copy_from_slice(bytes);
        Ok(out)
    };
    Ok((num(0)?, num(1)?))
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum MessageDigestAlgorithmChoice {
    #[serde(rename = "SHA-256")]
    V0,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "ASN.1 HEX")]
    V0,
    #[serde(rename = "P1363 HEX")]
    V1,
    #[serde(rename = "Raw JSON")]
    V2,
    #[serde(rename = "JSON Web Signature")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    ecdsa_private_key_pem: String,
    message_digest_algorithm: MessageDigestAlgorithmChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            ecdsa_private_key_pem: "".into(),
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("ecdsa_sign", self, data, max, |input, args| {
            ECDSASign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ecdsa_sign",4420,super::Bytes,super::Text).with_metadata(info!("crypto","Apply ECDSA Sign to local data.",["互操作"],"Hello","text")).with_sample_args("{\"ecdsa_private_key_pem\":\"-----BEGIN PRIVATE KEY-----\\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgQf9XRAhj0WnTd0oE\\n6nA8ayawH7ER8R/ei3m9r517R9+hRANCAARX0Tr2+tcoqtLf22Y1UTSJaaYYim4D\\nqN8An/fichPZe6S7XOku29xvb9oU5dVC1KLO9XKNXA8WJg38RoFaNNmt\\n-----END PRIVATE KEY-----\"}")}
