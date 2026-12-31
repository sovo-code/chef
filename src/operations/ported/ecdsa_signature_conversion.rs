// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the ECDSA Signature Conversion operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose};
use der::Decode;
use serde::{Deserialize, Serialize};

use super::{Failure, Param};

/// ECDSA Signature Conversion operation
struct ECDSASignatureConversion;

#[derive(Serialize, Deserialize)]
struct SignatureRS {
    r: String,
    s: String,
}

impl ECDSASignatureConversion {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?
            .trim()
            .to_string();

        let mut input_format = args.first().and_then(|v| v.as_str()).unwrap_or("Auto");
        let output_format = args.get(1).and_then(|v| v.as_str()).unwrap_or("ASN.1 HEX");

        // Detect input format if Auto
        if input_format == "Auto" {
            if input_str.starts_with('{') {
                input_format = "Raw JSON";
            } else if input_str.starts_with("30") && hex::decode(&input_str).is_ok() {
                // Heuristic for ASN.1 DER (starts with 0x30)
                input_format = "ASN.1 HEX";
            } else if hex::decode(&input_str).is_ok() {
                input_format = "P1363 HEX";
            } else {
                input_format = "JSON Web Signature";
            }
        }

        // Convert input to raw R and S bytes
        let (r_bytes, s_bytes) = match input_format {
            "ASN.1 HEX" => {
                let der_bytes = hex::decode(&input_str)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?;
                decode_asn1_sig(&der_bytes)?
            }
            "P1363 HEX" => {
                let bytes = hex::decode(&input_str)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?;
                if !matches!(bytes.len(), 64 | 96 | 132) {
                    return Err(Failure::InvalidInput("Invalid P1363 length".to_string()));
                }
                let mid = bytes.len() / 2;
                (bytes[..mid].to_vec(), bytes[mid..].to_vec())
            }
            "JSON Web Signature" => {
                let bytes = general_purpose::URL_SAFE_NO_PAD
                    .decode(&input_str)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid JWS: {}", e)))?;
                if !matches!(bytes.len(), 64 | 96 | 132) {
                    return Err(Failure::InvalidInput("Invalid JWS length".to_string()));
                }
                let mid = bytes.len() / 2;
                (bytes[..mid].to_vec(), bytes[mid..].to_vec())
            }
            "Raw JSON" => {
                let sig_rs: SignatureRS = serde_json::from_str(&input_str)
                    .map_err(|e| Failure::InvalidInput(format!("Invalid JSON: {}", e)))?;
                (
                    hex::decode(&sig_rs.r)
                        .map_err(|e| Failure::InvalidInput(format!("Invalid R hex: {}", e)))?,
                    hex::decode(&sig_rs.s)
                        .map_err(|e| Failure::InvalidInput(format!("Invalid S hex: {}", e)))?,
                )
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Input Format".to_string(),
                    reason: "Unsupported format".to_string(),
                });
            }
        };

        let longest = r_bytes.len().max(s_bytes.len());
        if r_bytes.is_empty() || s_bytes.is_empty() || longest > 66 {
            return Err(Failure::InvalidInput(
                "Expected two signature components of 1 to 66 bytes".into(),
            ));
        }
        let result = match output_format {
            "ASN.1 HEX" => hex::encode(encode_asn1_sig(&r_bytes, &s_bytes)?),
            "P1363 HEX" | "JSON Web Signature" => {
                // DER integers omit leading zeros. Preserve fixed-width input,
                // otherwise choose the smallest supported width that fits both.
                let width = match longest {
                    0..=32 => 32,
                    33..=48 => 48,
                    _ => 66,
                };
                let mut out = vec![0; 2 * width];
                out[width - r_bytes.len()..width].copy_from_slice(&r_bytes);
                out[2 * width - s_bytes.len()..].copy_from_slice(&s_bytes);
                if output_format == "P1363 HEX" {
                    hex::encode(out)
                } else {
                    general_purpose::URL_SAFE_NO_PAD.encode(out)
                }
            }
            "Raw JSON" => {
                let sig_rs = SignatureRS {
                    r: hex::encode(r_bytes),
                    s: hex::encode(s_bytes),
                };
                serde_json::to_string(&sig_rs)
                    .map_err(|e| Failure::ProcessingError(e.to_string()))?
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Output Format".to_string(),
                    reason: "Unsupported format".to_string(),
                });
            }
        };

        Ok(result.into_bytes())
    }
}

fn decode_asn1_sig(der_bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    use der::asn1::Uint;
    let sequence = der::asn1::SequenceOf::<Uint, 2>::from_der(der_bytes)
        .map_err(|e| Failure::InvalidInput(format!("Invalid ASN.1 DER: {}", e)))?;

    let r = sequence
        .get(0)
        .ok_or_else(|| Failure::InvalidInput("Missing R".to_string()))?
        .as_bytes()
        .to_vec();
    let s = sequence
        .get(1)
        .ok_or_else(|| Failure::InvalidInput("Missing S".to_string()))?
        .as_bytes()
        .to_vec();

    Ok((trim_leading_zeros(&r), trim_leading_zeros(&s)))
}

fn encode_asn1_sig(r: &[u8], s: &[u8]) -> Result<Vec<u8>, Failure> {
    use der::{Encode, asn1::Uint};
    let r_uint = Uint::new(r).map_err(|e| Failure::ProcessingError(format!("Invalid R: {}", e)))?;
    let s_uint = Uint::new(s).map_err(|e| Failure::ProcessingError(format!("Invalid S: {}", e)))?;

    let r_bytes = r_uint
        .to_der()
        .map_err(|e| Failure::ProcessingError(e.to_string()))?;
    let s_bytes = s_uint
        .to_der()
        .map_err(|e| Failure::ProcessingError(e.to_string()))?;
    let content_len = r_bytes.len() + s_bytes.len();

    let mut seq = vec![0x30];
    if content_len < 128 {
        seq.push(content_len as u8);
    } else if content_len < 256 {
        seq.push(0x81);
        seq.push(content_len as u8);
    } else {
        seq.push(0x82);
        seq.push((content_len >> 8) as u8);
        seq.push((content_len & 0xFF) as u8);
    }
    seq.extend(r_bytes);
    seq.extend(s_bytes);
    Ok(seq)
}

fn trim_leading_zeros(bytes: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i < bytes.len() && bytes[i] == 0 {
        i += 1;
    }
    if i == bytes.len() {
        vec![0]
    } else {
        bytes[i..].to_vec()
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "Auto")]
    V0,
    #[serde(rename = "ASN.1 HEX")]
    V1,
    #[serde(rename = "Raw JSON")]
    V2,
    #[serde(rename = "P1363 HEX")]
    V3,
    #[serde(rename = "JSON Web Signature")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "ASN.1 HEX")]
    V0,
    #[serde(rename = "Raw JSON")]
    V1,
    #[serde(rename = "P1363 HEX")]
    V2,
    #[serde(rename = "JSON Web Signature")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    input_format: InputFormatChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            input_format: InputFormatChoice::V0,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "ecdsa_signature_conversion",
            self,
            data,
            max,
            |input, args| ECDSASignatureConversion.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ecdsa_signature_conversion",4200,super::Bytes,super::Text).with_metadata(info!("crypto","Convert an ECDSA signature between hex, asn1 and json.",["互操作"],"3006020101020102","text")).with_sample_args("{}")}
