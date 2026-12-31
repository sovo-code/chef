// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RSA Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use openssl::{encrypt::Decrypter, rsa::Padding};

use super::{Failure, Param, rsa_backend};

/// RSA Decrypt operation
struct RSADecrypt;

impl RSADecrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let pem_key = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let password = args.get(1).and_then(|a| a.as_str()).unwrap_or("");
        let scheme = args.get(2).and_then(|a| a.as_str()).unwrap_or("RSA-OAEP");
        let md = args.get(3).and_then(|a| a.as_str()).unwrap_or("SHA-256");

        if pem_key.is_empty() || pem_key == "-----BEGIN RSA PRIVATE KEY-----" {
            return Err(Failure::InvalidInput(
                "Please enter a private key.".to_string(),
            ));
        }

        let priv_key = if password.is_empty() {
            rsa_backend::private_key_from_pem(pem_key)
        } else {
            openssl::pkey::PKey::private_key_from_pem_passphrase(
                pem_key.as_bytes(),
                password.as_bytes(),
            )
        }
        .map_err(|e| Failure::InvalidInput(format!("Failed to load private key: {e}")))?;

        let decrypted = match scheme {
            "RSA-OAEP" => {
                let digest = rsa_backend::digest(md)
                    .ok_or_else(|| Failure::InvalidInput(format!("Unsupported digest: {md}")))?;
                let mut decrypter = Decrypter::new(&priv_key)
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
                decrypter
                    .set_rsa_padding(Padding::PKCS1_OAEP)
                    .and_then(|_| decrypter.set_rsa_oaep_md(digest))
                    .and_then(|_| decrypter.set_rsa_mgf1_md(digest))
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
                let mut output = vec![
                    0;
                    decrypter.decrypt_len(&input).map_err(|e| {
                        Failure::InvalidInput(format!("Decryption failed: {e}"))
                    })?
                ];
                let len = decrypter
                    .decrypt(&input, &mut output)
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
                output.truncate(len);
                Ok(output)
            }
            "RSAES-PKCS1-V1_5" => {
                let mut decrypter = Decrypter::new(&priv_key)
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
                decrypter
                    .set_rsa_padding(Padding::PKCS1)
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
                let mut output = vec![
                    0;
                    decrypter.decrypt_len(&input).map_err(|e| {
                        Failure::InvalidInput(format!("Decryption failed: {e}"))
                    })?
                ];
                let len = decrypter
                    .decrypt(&input, &mut output)
                    .map_err(|e| Failure::InvalidInput(format!("Decryption failed: {e}")))?;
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

        Ok(decrypted)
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
    rsa_private_key_pem: String,
    key_password: String,
    encryption_scheme: EncryptionSchemeChoice,
    message_digest_algorithm: MessageDigestAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rsa_private_key_pem: "".into(),
            key_password: "".into(),
            encryption_scheme: EncryptionSchemeChoice::V0,
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rsa_decrypt", self, data, max, |input, args| {
            RSADecrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rsa_decrypt",4550,super::Bytes,super::Bytes).with_metadata(info!("crypto","RSA Decrypt with OpenSSL.",["互操作"],"46b5804cff201416174c3fdc5bcd93268d91299e3a2a7c51321200f930b7835dc2c779ec43c46f78ec8e7565f28d9452bc890cca5e5701b3625fb36299c05686abe6f97b799be07cb8c5f8d928537dc2090678ea0f63efc3d2cb1454b2a934e9b98d81b44c7adf4c1623f3df0efcb6bb3556c8497710c21c30b5e2a814cbc56988221f6516b3704a15c7d42d35ca3977279a1db311df31f888b13437842c9cec5d6b2f518e8a801abd8da8b4213f8462b95186a62104afc16e468ca03c87826996aa6878d55d7f81cc918f0a460dd4cb5b1859a9331a57aac7e6d757ba7902e1b20250f329f08b6a2a60764c58d2ed55b34062f0bc2eb3e3f85c3c9a514159d1","hex")).with_sample_args("{\"rsa_private_key_pem\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDniVj5le3WqBgl\\nQcZUD+lwlXbZeT7UMZVSNRGNM6vwTWtgmInfJrOTjUpltndxDnyafjPrzUgvjzE4\\nnV+BUhzatJeH8d/MFyEWfyjvSJvG/dVJ4rtB9g8XZWEgz3iFPqFRD43qwoWTLNw0\\neP9E5J1Z+I+eR07f35z0j8GxvXc54lq/Fp5fvSy4AEwoUsdnIJAja/36lgSjlkvd\\nSacS8dPmgBxlUXnr8S2U705mri5boy62xzYWfbC4s1YcyupD1PjmZTDmvQnruqXy\\nHMjWg/0Rabexr8Mi2nDf4QnPLmaHLIaBPz4vpx2nffURy6muygaLFKehWo49SLrd\\nExiH4CpFAgMBAAECggEAK30HOr3X8eEZw+myTDi+4ngYXimhTO7ROqMgHFLvwQ9x\\nky+jecgFo7m+lxMqJRCRA92fd/NTUyeEmbspZJtdMxEHgy/Bls5jVxvkPul25O3p\\nYVrWTEHgvMa8cxK08uX8G8Mdp1IJD8c1xx9Q5wo/qdX/d72yCWexTdgwi+dn3PWV\\nDxRZGJYMmVfAL3g0OkZLRALzuqKlgRIR3AjhGFh5jzctBOjY50xcLWD+wmOVW+12\\n6s6+lnHODVr+wqnz4/DLL3Ck4gYJgOBpSsJLjs1xGELUVQ6QS/1sakOoS0P9wA0V\\nh/+YWW92/4l1Nijz/mCGoNvzH9cM0u7u+0aDi1xNoQKBgQD7lmcEeQ/33oOnRoSG\\n87jmlyvl3//7BCscu/511a/DSps/3wtqzIUWELGPLL2HPg5+/XCq4uhQhzZVFJeO\\nYyX+/CqKydxq1A23KUZd+OjZZ0kOQhRchPpoVtOL76zzvqQp1opx/h9jRI7OeJRG\\navU+pNjc8R8fukMRUMecDeIz1QKBgQDrmOso9EkAvrwYT5hU4l3YZaLlO5KXwUOh\\nOEzybYa9BabnBnKxde6ahZ7gURHMR4rU9zSi8psNqu5a+bteqquFdSVV7+UyO4/6\\n2oYH2W+tA4ZbYywxNYLwEwH6t/71JeoVygNvHbmXEr34ooJY3rn2jJ4utI3mCD3z\\ndL4Pc38EsQKBgGhFa6jk7ANVS8dWaLLt7GJVoTIC5rsIfT3JhKsdx1zvXOzZ6od3\\nAGmmvZCTgHG+/I8RR1Lr/FDz2Ubl4/J1kVfe91rSUvJLtOuGxc1Izmjcb+Di7kFy\\nM75uzfqfeVUEXFGiw3p/Uk74KR/Vxc5xofc2p1La9IVX01gn3LMG5guJAoGBAISm\\noSF6CfClc/qsNjT1D6nb8A/pruxLIO0RaiHFkWu0VvkVJFbO8/2E5qOegcrnLUAj\\nwDtPJgZYC8Slf94ZcmG+R7tPS1kxOCwiBf09bCeaKHgkKqm6W3MZALBOEPuu0VJb\\nX/ucXPa20se/mGy5WzN6kUXy20J9uYPuY2UHvqjBAoGBAPlaT4jUm5Y1ESkjq4mL\\nGQDu+ES9uRvp+W4R3FfAemvU/tuMvW0o4PAL5psHvWE6s6xRMYiYBF8E4uIJfLzF\\nFxN3jtA8w5OUyR4IsK+iu/a82+ymiVbkBQDV6vdzxwFBfk2UI7E3gENpcpmIGtl+\\n/qay++4ysNulbnYizTdd2ieJ\\n-----END PRIVATE KEY-----\"}")}
