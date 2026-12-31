// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parse CSR operation.
 * -----------------------------------------------------------------------------
 */

use x509_cert::{der::Decode, request::CertReq as CertificationRequest};

use super::{Failure, Param};

/// Parse CSR operation
struct ParseCSR;

impl ParseCSR {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(b"No input".to_vec());
        }

        let input = if args.first().and_then(Param::as_str) == Some("DER Hex") {
            hex::decode(input).map_err(|e| Failure::InvalidInput(e.to_string()))?
        } else {
            input
        };
        let input_str = String::from_utf8_lossy(&input);
        let der_bytes = if input_str.contains("-----BEGIN") {
            // Very basic PEM decoding
            let lines: Vec<&str> = input_str
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect();
            let b64 = lines.concat();
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64.trim())
                .map_err(|e| Failure::InvalidInput(format!("Invalid PEM: {}", e)))?
        } else {
            input
        };

        let csr = CertificationRequest::from_der(&der_bytes)
            .map_err(|e| Failure::InvalidInput(format!("Failed to parse CSR: {}", e)))?;

        let info = &csr.info;

        let mut output = String::new();
        output.push_str("Subject\n");
        output.push_str(&format!("  {}\n", info.subject));

        output.push_str("Public Key\n");
        output.push_str(&format!(
            "  Algorithm:      {:?}\n",
            info.public_key.algorithm.oid
        ));
        output.push_str(&format!(
            "  Public Key:     {}\n",
            hex::encode(info.public_key.subject_public_key.raw_bytes())
        ));

        output.push_str("Signature\n");
        output.push_str(&format!("  Algorithm:      {:?}\n", csr.algorithm.oid));
        output.push_str(&format!(
            "  Signature:      {}\n",
            hex::encode(csr.signature.raw_bytes())
        ));

        // Requested Extensions
        output.push_str("Requested Extensions\n");
        for attr in info.attributes.iter() {
            output.push_str(&format!("  Attribute:      {:?}\n", attr.oid));
            // In a real implementation we would parse the attribute values (e.g. extensionRequest)
        }

        Ok(output.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "PEM")]
    V0,
    #[serde(rename = "DER Hex")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    input_format: InputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            input_format: InputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("parse_csr", self, data, max, |input, args| {
            ParseCSR.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parse_csr",3630,super::Bytes,super::Text).with_metadata(info!("format","Parse Certificate Signing Request (CSR) for an X.509 certificate",["格式"],"-----BEGIN CERTIFICATE REQUEST-----\nMIHSMHkCAQAwFzEVMBMGA1UEAwwMY2hlZi5leGFtcGxlMFkwEwYHKoZIzj0CAQYI\nKoZIzj0DAQcDQgAEngDJq8+csS4ad+zu8TD0FMOXS/P5oKxEmljOMC07ZcGzE7EV\nFSz34snP2FLo3C3veFGTzCvjb2cgiSMho2DrOKAAMAoGCCqGSM49BAMCA0kAMEYC\nIQDQj2nPuiNEMBQ+My2fGjJ3UX+f9ovQLDzpWq8e8Y81+wIhAL805REY59TS5Vbl\nprBeM7kjzHLDgbScc1rbR5xbk0mP\n-----END CERTIFICATE REQUEST-----\n","text"))}
