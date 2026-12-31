// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parse X.509 certificate operation.
 * -----------------------------------------------------------------------------
 */

use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use x509_parser::{pem::Pem, prelude::*};

use super::{Failure, Param};

/// Parse X.509 certificate operation
struct ParseX509Certificate;

impl ParseX509Certificate {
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

        let (_, cert) = X509Certificate::from_der(&der_data)
            .map_err(|e| Failure::ProcessingError(format!("X509 parse error: {}", e)))?;

        let mut out = String::new();
        out.push_str(&format!(
            "Version:          {} (0x{:x})\n",
            cert.version().0 + 1,
            cert.version().0
        ));
        let serial_hex = hex::encode(cert.raw_serial());
        out.push_str(&format!(
            "Serial number:    {} (0x{})\n",
            cert.serial, serial_hex
        ));
        out.push_str(&format!(
            "Algorithm ID:     {}\n",
            cert.signature_algorithm.algorithm
        ));

        out.push_str("Validity\n");
        out.push_str(&format!(
            "  Not Before:     {} (dd-mm-yyyy hh:mm:ss)\n",
            cert.validity()
                .not_before
                .to_rfc2822()
                .unwrap_or_else(|_| "Invalid".to_string())
        ));
        out.push_str(&format!(
            "  Not After:      {} (dd-mm-yyyy hh:mm:ss)\n",
            cert.validity()
                .not_after
                .to_rfc2822()
                .unwrap_or_else(|_| "Invalid".to_string())
        ));

        out.push_str("Issuer\n");
        out.push_str(&format!("  {}\n", cert.issuer()));

        out.push_str("Subject\n");
        out.push_str(&format!("  {}\n", cert.subject()));

        out.push_str("Fingerprints\n");
        let mut md5 = Md5::new();
        md5.update(&der_data);
        out.push_str(&format!(
            "  MD5:            {}\n",
            hex::encode(md5.finalize())
        ));

        let mut sha1 = Sha1::new();
        sha1.update(&der_data);
        out.push_str(&format!(
            "  SHA1:           {}\n",
            hex::encode(sha1.finalize())
        ));

        let mut sha256 = Sha256::new();
        sha256.update(&der_data);
        out.push_str(&format!(
            "  SHA256:         {}\n",
            hex::encode(sha256.finalize())
        ));

        out.push_str("Public Key\n");
        let pk = cert.public_key();
        out.push_str(&format!("  Algorithm:      {}\n", pk.algorithm.algorithm));
        // Note: Full detail of public key is complex to port exactly as CyberChef due to jsrsasign vs x509-parser differences.
        // We provide the raw key for now.
        out.push_str(&format!(
            "  Raw Key:        {}\n",
            hex::encode(&pk.subject_public_key.data)
        ));

        out.push_str("Certificate Signature\n");
        out.push_str(&format!(
            "  Algorithm:      {}\n",
            cert.signature_algorithm.algorithm
        ));
        out.push_str(&format!(
            "  Signature:      {}\n",
            hex::encode(&cert.signature_value.data)
        ));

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
        super::apply("parse_x509_certificate", self, data, max, |input, args| {
            ParseX509Certificate.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parse_x509_certificate",3610,super::Bytes,super::Text).with_metadata(info!("format","Apply Parse X.509 certificate to local input.",["格式"],"-----BEGIN CERTIFICATE-----\nMIIDnzCCAoegAwIBAgIUbM0dzAiaSIfbRpF4CpQcH5nbSM0wDQYJKoZIhvcNAQEL\nBQAwXzELMAkGA1UEBhMCREUxEDAOBgNVBAgMB0JhdmFyaWExDzANBgNVBAcMBk11\nbmljaDEUMBIGA1UECgwLcnhjaGVmIHRlc3QxFzAVBgNVBAMMDnJ4Y2hlZi5leGFt\ncGxlMB4XDTI2MDgxODE0MzU0NloXDTM2MDgxNTE0MzU0NlowXzELMAkGA1UEBhMC\nREUxEDAOBgNVBAgMB0JhdmFyaWExDzANBgNVBAcMBk11bmljaDEUMBIGA1UECgwL\ncnhjaGVmIHRlc3QxFzAVBgNVBAMMDnJ4Y2hlZi5leGFtcGxlMIIBIjANBgkqhkiG\n9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzweoUS7vt0Ccqz4V10EGvZyLhKbOJ0sZYJnX\n29M//n1T/4HS5VGBOjzh+yUur8YzCpTsFUVw8NyUlwYEeq2JvfjgFqs2x0MrOdyg\nu6I9fLSYVfBYBtXHKeyYd3DiTs8e4YuDNa069d95fpFyW54nSgUx6yOqSbGJ6FK+\nx4PcYTFzBEjrDd0H837HygwxPPvUdJWoxwlHHXxXDNnxQuNIhWoqWx4xZx6Y5Apk\nH1v0IAY8A9NyAtgDS8/FekWN9ikY3jC6Ve8JCye7wZH6kOE3FiNi91THYPXskV4W\nWqM5xCdGdnXQsQERV2gCatd8s77Ncjbf1MFSNXWYmOIH5cAx/wIDAQABo1MwUTAd\nBgNVHQ4EFgQUcpJBPqizZs2vQELBXIFvhU9D3xIwHwYDVR0jBBgwFoAUcpJBPqiz\nZs2vQELBXIFvhU9D3xIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC\nAQEAqYJ/ZoIX97OSJ/8K7g7VhbHMsJf4iv/93XWJ97rOsxinGAm5hv1FzI7Qk9D8\nJ61cW1AgZODkrjCrQ0HIiPADivaDzKmOMxYa3CVrqXRLf+DUQB3YdWfAEkx4WbWh\n3OCQrTBpbg1gMfghnHMz4kk+hYoPNU0PRsxQZLXT8HhuKWKpvh6WR/v1MBvcopzt\nTtDrWCCbK2FCplTFlu5ZKB09UaJl7tJ45eE3qJ7cCyyiJp9c0UC6aYrn6hqNTu/7\nN6OJ8ZhjXuDyw8HHqeIpNPSkzxD4PF5wOS4flOjCwsBbcsmJIgtCIoImgzNNl2wu\nDHknJUnF35XbzUVLXggsmv0IkA==\n-----END CERTIFICATE-----\n","text"))}
