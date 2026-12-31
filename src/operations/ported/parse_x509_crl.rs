// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parse X.509 CRL operation.
 * -----------------------------------------------------------------------------
 */

use x509_parser::{pem::Pem, prelude::*};

use super::{Failure, Param};

/// Parse X.509 CRL operation
struct ParseX509CRL;

impl ParseX509CRL {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok("No input".to_string().into_bytes());
        }

        let input_format = args.first().and_then(|v| v.as_str()).unwrap_or("PEM");

        let der_data = match input_format {
            "DER Hex" => {
                let s = String::from_utf8_lossy(&input).replace(|c: char| c.is_whitespace(), "");
                hex::decode(s).map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?
            }
            "PEM" => {
                let pem = Pem::iter_from_buffer(&input)
                    .next()
                    .ok_or_else(|| Failure::InvalidInput("No PEM block found".to_string()))?
                    .map_err(|e| Failure::InvalidInput(format!("PEM error: {}", e)))?;
                pem.contents
            }
            "Base64" => {
                let s = String::from_utf8_lossy(&input).replace(|c: char| c.is_whitespace(), "");
                data_encoding::BASE64
                    .decode(s.as_bytes())
                    .map_err(|e| Failure::InvalidInput(format!("Invalid base64: {}", e)))?
            }
            "Raw" => input,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Input format".to_string(),
                    reason: "Unknown format".to_string(),
                });
            }
        };

        let (_, crl) = CertificateRevocationList::from_der(&der_data)
            .map_err(|e| Failure::ProcessingError(format!("CRL parse error: {}", e)))?;

        let mut out = String::new();
        out.push_str("Certificate Revocation List (CRL):\n");
        out.push_str(&format!(
            "    Version: {}\n",
            match crl.version() {
                Some(X509Version::V1) => "1 (0x0)",
                Some(X509Version::V2) => "2 (0x1)",
                _ => "Unknown",
            }
        ));
        out.push_str(&format!(
            "    Signature Algorithm: {}\n",
            crl.signature_algorithm.algorithm
        ));
        out.push_str(&format!("    Issuer:\n        {}\n", crl.issuer()));
        out.push_str(&format!(
            "    Last Update: {}\n",
            crl.tbs_cert_list
                .this_update
                .to_rfc2822()
                .unwrap_or_else(|_| "Invalid".to_string())
        ));
        if let Some(next_update) = &crl.tbs_cert_list.next_update {
            out.push_str(&format!(
                "    Next Update: {}\n",
                next_update
                    .to_rfc2822()
                    .unwrap_or_else(|_| "Invalid".to_string())
            ));
        }

        out.push_str("\nRevoked Certificates:\n");
        let revoked = crl.iter_revoked_certificates().collect::<Vec<_>>();
        if revoked.is_empty() {
            out.push_str("    No Revoked Certificates.\n");
        } else {
            for r in revoked {
                out.push_str(&format!(
                    "    Serial Number: {}\n",
                    r.user_certificate.to_str_radix(16).to_uppercase()
                ));
                out.push_str(&format!(
                    "        Revocation Date: {}\n",
                    r.revocation_date
                        .to_rfc2822()
                        .unwrap_or_else(|_| "Invalid".to_string())
                ));
            }
        }

        out.push_str("\nSignature Value:\n");
        out.push_str(&format!("    {}", hex::encode(crl.signature_value.data)));

        Ok(out.into_bytes())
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
        super::apply("parse_x509_crl", self, data, max, |input, args| {
            ParseX509CRL.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parse_x509_crl",3620,super::Bytes,super::Text).with_metadata(info!("format","Parse Certificate Revocation List (CRL)",["格式"],"-----BEGIN X509 CRL-----\nMIGbMEMwCgYIKoZIzj0EAwIwFzEVMBMGA1UEAwwMY2hlZi5leGFtcGxlFw0yNjEy\nMzAyMDEwMTVaFw0yNjEyMzEyMDEwMTVaMAoGCCqGSM49BAMCA0gAMEUCIDBnG0AY\nXTl6I+v8z3WalulDe2Dbvst9WJH/grKtHZl6AiEAw4rCgKkqKzR4IkzxoMZQrZiG\ndFM2NMoiPKmMe3RprlM=\n-----END X509 CRL-----\n","text"))}
