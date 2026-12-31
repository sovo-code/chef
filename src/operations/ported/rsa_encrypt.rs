// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RSA Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use openssl::{encrypt::Encrypter, rsa::Padding};

use super::{Failure, Param, rsa_backend};

/// RSA Encrypt operation
struct RSAEncrypt;

impl RSAEncrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let pem_key = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let scheme = args.get(1).and_then(|a| a.as_str()).unwrap_or("RSA-OAEP");
        let md = args.get(2).and_then(|a| a.as_str()).unwrap_or("SHA-256");

        if pem_key.is_empty() || pem_key == "-----BEGIN RSA PUBLIC KEY-----" {
            return Err(Failure::InvalidInput(
                "Please enter a public key.".to_string(),
            ));
        }

        let pub_key = rsa_backend::public_key_from_pem(pem_key)
            .map_err(|e| Failure::InvalidInput(format!("Failed to load public key: {}", e)))?;

        let encrypted = match scheme {
            "RSA-OAEP" => {
                let digest = rsa_backend::digest(md)
                    .ok_or_else(|| Failure::InvalidInput(format!("Unsupported digest: {}", md)))?;
                let mut encrypter = Encrypter::new(&pub_key)
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                encrypter
                    .set_rsa_padding(Padding::PKCS1_OAEP)
                    .and_then(|_| encrypter.set_rsa_oaep_md(digest))
                    .and_then(|_| encrypter.set_rsa_mgf1_md(digest))
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                let mut output = vec![
                    0;
                    encrypter.encrypt_len(&input).map_err(|e| {
                        Failure::InvalidInput(format!("Encryption failed: {e}"))
                    })?
                ];
                let len = encrypter
                    .encrypt(&input, &mut output)
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                output.truncate(len);
                Ok(output)
            }
            "RSAES-PKCS1-V1_5" => {
                let mut encrypter = Encrypter::new(&pub_key)
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                encrypter
                    .set_rsa_padding(Padding::PKCS1)
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                let mut output = vec![
                    0;
                    encrypter.encrypt_len(&input).map_err(|e| {
                        Failure::InvalidInput(format!("Encryption failed: {e}"))
                    })?
                ];
                let len = encrypter
                    .encrypt(&input, &mut output)
                    .map_err(|e| Failure::InvalidInput(format!("Encryption failed: {e}")))?;
                output.truncate(len);
                Ok(output)
            }
            _ => {
                return Err(Failure::InvalidInput(format!(
                    "Unsupported encryption scheme: {}",
                    scheme
                )));
            }
        }?;

        Ok(encrypted)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EncryptionSchemeChoice {
    #[serde(rename = "RSA-OAEP")]
    V0,
    #[serde(rename = "RSAES-PKCS1-V1_5")]
    V1,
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
    encryption_scheme: EncryptionSchemeChoice,
    message_digest_algorithm: MessageDigestAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rsa_public_key_pem: "".into(),
            encryption_scheme: EncryptionSchemeChoice::V0,
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rsa_encrypt", self, data, max, |input, args| {
            RSAEncrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rsa_encrypt",4540,super::Bytes,super::Bytes).with_metadata(info!("crypto","RSA Encrypt with OpenSSL.",["互操作"],"Hello","text")).with_sample_args("{\"rsa_public_key_pem\":\"-----BEGIN PUBLIC KEY-----\\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA54lY+ZXt1qgYJUHGVA/p\\ncJV22Xk+1DGVUjURjTOr8E1rYJiJ3yazk41KZbZ3cQ58mn4z681IL48xOJ1fgVIc\\n2rSXh/HfzBchFn8o70ibxv3VSeK7QfYPF2VhIM94hT6hUQ+N6sKFkyzcNHj/ROSd\\nWfiPnkdO39+c9I/Bsb13OeJavxaeX70suABMKFLHZyCQI2v9+pYEo5ZL3UmnEvHT\\n5oAcZVF56/EtlO9OZq4uW6Mutsc2Fn2wuLNWHMrqQ9T45mUw5r0J67ql8hzI1oP9\\nEWm3sa/DItpw3+EJzy5mhyyGgT8+L6cdp331EcuprsoGixSnoVqOPUi63RMYh+Aq\\nRQIDAQAB\\n-----END PUBLIC KEY-----\"}").variable_output()}
