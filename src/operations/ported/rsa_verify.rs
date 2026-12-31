// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RSA Verify operation.
 * -----------------------------------------------------------------------------
 */

use base64::{Engine as _, engine::general_purpose};
use openssl::{rsa::Padding, sign::Verifier};

use super::{Failure, Param, rsa_backend};

/// RSA Verify operation
struct RSAVerify;

impl RSAVerify {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let pem_key = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let message = args.get(1).and_then(|a| a.as_str()).unwrap_or("");
        let format = args.get(2).and_then(|a| a.as_str()).unwrap_or("Raw");
        let md_algo = args.get(3).and_then(|a| a.as_str()).unwrap_or("SHA-256");

        if pem_key.is_empty()
            || pem_key == "-----BEGIN RSA PUBLIC KEY-----"
            || pem_key == "-----BEGIN PUBLIC KEY-----"
        {
            return Err(Failure::InvalidArgument {
                name: "RSA Public Key (PEM)".to_string(),
                reason: "Please enter a public key.".to_string(),
            });
        }

        let pub_key = rsa_backend::public_key_from_pem(pem_key)
            .map_err(|e| Failure::InvalidInput(format!("Failed to load public key: {}", e)))?;

        let message_bytes = match format {
            "Raw" => message.as_bytes().to_vec(),
            "Hex" => hex::decode(message.trim().replace([' ', '\n', '\r'], "")).map_err(|e| {
                Failure::InvalidArgument {
                    name: "Message".to_string(),
                    reason: format!("Invalid hex: {}", e),
                }
            })?,
            "Base64" => general_purpose::STANDARD
                .decode(message.trim())
                .map_err(|e| Failure::InvalidArgument {
                    name: "Message".to_string(),
                    reason: format!("Invalid base64: {}", e),
                })?,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Message format".to_string(),
                    reason: format!("Unsupported format: {}", format),
                });
            }
        };

        let digest = rsa_backend::digest(md_algo).ok_or_else(|| Failure::InvalidArgument {
            name: "Message Digest Algorithm".to_string(),
            reason: format!("Unsupported algorithm: {md_algo}"),
        })?;
        let mut verifier = Verifier::new(digest, &pub_key)
            .map_err(|e| Failure::InvalidInput(format!("Verification failed: {e}")))?;
        verifier
            .set_rsa_padding(Padding::PKCS1)
            .map_err(|e| Failure::InvalidInput(format!("Verification failed: {e}")))?;
        verifier
            .update(&message_bytes)
            .map_err(|e| Failure::InvalidInput(format!("Verification failed: {e}")))?;
        let result = verifier.verify(&input);

        match result {
            Ok(true) => Ok("Verified OK".as_bytes().to_vec()),
            _ => Ok("Verification Failure".as_bytes().to_vec()),
        }
    }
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
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum MessageDigestAlgorithmChoice {
    #[serde(rename = "SHA-256")]
    V0,
    #[serde(rename = "SHA-384")]
    V1,
    #[serde(rename = "SHA-512")]
    V2,
    #[serde(rename = "SHA-224")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    rsa_public_key_pem: String,
    message: String,
    message_format: MessageFormatChoice,
    message_digest_algorithm: MessageDigestAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rsa_public_key_pem: "".into(),
            message: "".into(),
            message_format: MessageFormatChoice::V0,
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rsa_verify", self, data, max, |input, args| {
            RSAVerify.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rsa_verify",4570,super::Bytes,super::Text).with_metadata(info!("crypto","RSA Verify with OpenSSL.",["互操作"],"3fbefcc1684e90a3538d504b7196adec51dfc9d6fe79d841db5003fe0eb4e1ad063c551911777e25aedc3062875ae0e5fef32c419a33b907242a8c523eb43ff260eb311873c66c2d669d3a9a0f73c2be145da54b3f32e0793cc8850b6ad9ef8954ae0c24e385bd18d08b060c1dd52ac1a864b1e9c431dd10c1ee42614d115c9dc0602e22e5e04825a58d389dd18853ddbe06f516f339d06788fc553c8dde4ac2626111b49faa40947ffbc1dc60f5e516262be2def23d91b0dd8dd984a704deb6a7ad537fa8c6a083d0684dbd87f4f304aadfe0cc4de61d4a4d837e55103b68cd31e382cfede921d2e1e1572382764f1f99f09dcb96e8a100a8f74609a4c794bb","hex")).with_sample_args("{\"rsa_public_key_pem\":\"-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA54lY+ZXt1qgYJUHGVA/p\\ncJV22Xk+1DGVUjURjTOr8E1rYJiJ3yazk41KZbZ3cQ58mn4z681IL48xOJ1fgVIc\\n2rSXh/HfzBchFn8o70ibxv3VSeK7QfYPF2VhIM94hT6hUQ+N6sKFkyzcNHj/ROSd\\nWfiPnkdO39+c9I/Bsb13OeJavxaeX70suABMKFLHZyCQI2v9+pYEo5ZL3UmnEvHT\\n5oAcZVF56/EtlO9OZq4uW6Mutsc2Fn2wuLNWHMrqQ9T45mUw5r0J67ql8hzI1oP9\\nEWm3sa/DItpw3+EJzy5mhyyGgT8+L6cdp331EcuprsoGixSnoVqOPUi63RMYh+Aq\\nRQIDAQAB\\n-----END PUBLIC KEY-----\",\"message\":\"Hello\"}")}
