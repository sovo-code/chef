// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Public Key from Certificate operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

use super::{Failure, Param};

/// Public Key from Certificate operation
struct PubKeyFromCert;

impl PubKeyFromCert {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let mut output = String::new();

        let begin_marker = "-----BEGIN CERTIFICATE-----";
        let end_marker = "-----END CERTIFICATE-----";

        let mut start = 0;
        while let Some(begin_idx) = input_str[start..].find(begin_marker) {
            let actual_begin = start + begin_idx;
            if let Some(end_idx) = input_str[actual_begin..].find(end_marker) {
                let actual_end = actual_begin + end_idx + end_marker.len();
                let pem_content = &input_str[actual_begin..actual_end];

                let base64_data = pem_content
                    .replace(begin_marker, "")
                    .replace(end_marker, "")
                    .replace("\r", "")
                    .replace("\n", "")
                    .replace(" ", "");

                let der = general_purpose::STANDARD.decode(base64_data).map_err(|e| {
                    Failure::ProcessingError(format!("Invalid base64 in PEM: {}", e))
                })?;

                let cert = Certificate::from_der(&der).map_err(|e| {
                    Failure::ProcessingError(format!("Failed to parse certificate: {}", e))
                })?;

                let spki_der = cert
                    .tbs_certificate
                    .subject_public_key_info
                    .to_der()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode public key: {}", e))
                    })?;

                let b64 = general_purpose::STANDARD.encode(spki_der);

                output.push_str("-----BEGIN PUBLIC KEY-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    output.push_str(std::str::from_utf8(chunk).unwrap());
                    output.push('\n');
                }
                output.push_str("-----END PUBLIC KEY-----\n");

                start = actual_end;
            } else {
                break;
            }
        }

        if output.is_empty() {
            // Try parsing input as raw DER if no PEM markers found
            if let Ok(cert) = Certificate::from_der(&input) {
                let spki_der = cert
                    .tbs_certificate
                    .subject_public_key_info
                    .to_der()
                    .map_err(|e| {
                        Failure::ProcessingError(format!("Failed to encode public key: {}", e))
                    })?;
                let b64 = general_purpose::STANDARD.encode(spki_der);
                output.push_str("-----BEGIN PUBLIC KEY-----\n");
                for chunk in b64.as_bytes().chunks(64) {
                    output.push_str(std::str::from_utf8(chunk).unwrap());
                    output.push('\n');
                }
                output.push_str("-----END PUBLIC KEY-----\n");
            }
        }

        if output.is_empty() {
            return Err(Failure::InvalidInput(
                "Expected a PEM or DER certificate".into(),
            ));
        }
        Ok(output.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "public_key_from_certificate",
            self,
            data,
            max,
            |input, args| PubKeyFromCert.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("public_key_from_certificate",4340,super::Bytes,super::Text).with_metadata(info!("format","Extracts the Public Key from a Certificate.",["格式"],"-----BEGIN CERTIFICATE-----\nMIIDnzCCAoegAwIBAgIUbM0dzAiaSIfbRpF4CpQcH5nbSM0wDQYJKoZIhvcNAQEL\nBQAwXzELMAkGA1UEBhMCREUxEDAOBgNVBAgMB0JhdmFyaWExDzANBgNVBAcMBk11\nbmljaDEUMBIGA1UECgwLcnhjaGVmIHRlc3QxFzAVBgNVBAMMDnJ4Y2hlZi5leGFt\ncGxlMB4XDTI2MDgxODE0MzU0NloXDTM2MDgxNTE0MzU0NlowXzELMAkGA1UEBhMC\nREUxEDAOBgNVBAgMB0JhdmFyaWExDzANBgNVBAcMBk11bmljaDEUMBIGA1UECgwL\ncnhjaGVmIHRlc3QxFzAVBgNVBAMMDnJ4Y2hlZi5leGFtcGxlMIIBIjANBgkqhkiG\n9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzweoUS7vt0Ccqz4V10EGvZyLhKbOJ0sZYJnX\n29M//n1T/4HS5VGBOjzh+yUur8YzCpTsFUVw8NyUlwYEeq2JvfjgFqs2x0MrOdyg\nu6I9fLSYVfBYBtXHKeyYd3DiTs8e4YuDNa069d95fpFyW54nSgUx6yOqSbGJ6FK+\nx4PcYTFzBEjrDd0H837HygwxPPvUdJWoxwlHHXxXDNnxQuNIhWoqWx4xZx6Y5Apk\nH1v0IAY8A9NyAtgDS8/FekWN9ikY3jC6Ve8JCye7wZH6kOE3FiNi91THYPXskV4W\nWqM5xCdGdnXQsQERV2gCatd8s77Ncjbf1MFSNXWYmOIH5cAx/wIDAQABo1MwUTAd\nBgNVHQ4EFgQUcpJBPqizZs2vQELBXIFvhU9D3xIwHwYDVR0jBBgwFoAUcpJBPqiz\nZs2vQELBXIFvhU9D3xIwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC\nAQEAqYJ/ZoIX97OSJ/8K7g7VhbHMsJf4iv/93XWJ97rOsxinGAm5hv1FzI7Qk9D8\nJ61cW1AgZODkrjCrQ0HIiPADivaDzKmOMxYa3CVrqXRLf+DUQB3YdWfAEkx4WbWh\n3OCQrTBpbg1gMfghnHMz4kk+hYoPNU0PRsxQZLXT8HhuKWKpvh6WR/v1MBvcopzt\nTtDrWCCbK2FCplTFlu5ZKB09UaJl7tJ45eE3qJ7cCyyiJp9c0UC6aYrn6hqNTu/7\nN6OJ8ZhjXuDyw8HHqeIpNPSkzxD4PF5wOS4flOjCwsBbcsmJIgtCIoImgzNNl2wu\nDHknJUnF35XbzUVLXggsmv0IkA==\n-----END CERTIFICATE-----\n","text")).with_sample_args("{}")}
