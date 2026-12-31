// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RSA Sign operation.
 * -----------------------------------------------------------------------------
 */

use openssl::{rsa::Padding, sign::Signer};

use super::{Failure, Param, rsa_backend};

/// RSA Sign operation
struct RSASign;

impl RSASign {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let pem_key = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let password = args.get(1).and_then(|a| a.as_str()).unwrap_or("");
        let md_algo = args.get(2).and_then(|a| a.as_str()).unwrap_or("SHA-256");

        if pem_key.is_empty()
            || pem_key == "-----BEGIN RSA PRIVATE KEY-----"
            || pem_key == "-----BEGIN PRIVATE KEY-----"
        {
            return Err(Failure::InvalidArgument {
                name: "RSA Private Key (PEM)".to_string(),
                reason: "Please enter a private key.".to_string(),
            });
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
        let digest = rsa_backend::digest(md_algo).ok_or_else(|| Failure::InvalidArgument {
            name: "Message Digest Algorithm".to_string(),
            reason: format!("Unsupported algorithm: {md_algo}"),
        })?;
        let mut signer = Signer::new(digest, &priv_key)
            .map_err(|e| Failure::ProcessingError(format!("Signing failed: {e}")))?;
        signer
            .set_rsa_padding(Padding::PKCS1)
            .map_err(|e| Failure::ProcessingError(format!("Signing failed: {e}")))?;
        signer
            .update(&input)
            .map_err(|e| Failure::ProcessingError(format!("Signing failed: {e}")))?;
        let signature = signer
            .sign_to_vec()
            .map_err(|e| Failure::ProcessingError(format!("Signing failed: {e}")))?;

        Ok(signature)
    }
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
    message_digest_algorithm: MessageDigestAlgorithmChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            rsa_private_key_pem: "".into(),
            key_password: "".into(),
            message_digest_algorithm: MessageDigestAlgorithmChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rsa_sign", self, data, max, |input, args| {
            RSASign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rsa_sign",4560,super::Bytes,super::Bytes).with_metadata(info!("crypto","RSA Sign with OpenSSL.",["互操作"],"Hello","text")).with_sample_args("{\"rsa_private_key_pem\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDniVj5le3WqBgl\\nQcZUD+lwlXbZeT7UMZVSNRGNM6vwTWtgmInfJrOTjUpltndxDnyafjPrzUgvjzE4\\nnV+BUhzatJeH8d/MFyEWfyjvSJvG/dVJ4rtB9g8XZWEgz3iFPqFRD43qwoWTLNw0\\neP9E5J1Z+I+eR07f35z0j8GxvXc54lq/Fp5fvSy4AEwoUsdnIJAja/36lgSjlkvd\\nSacS8dPmgBxlUXnr8S2U705mri5boy62xzYWfbC4s1YcyupD1PjmZTDmvQnruqXy\\nHMjWg/0Rabexr8Mi2nDf4QnPLmaHLIaBPz4vpx2nffURy6muygaLFKehWo49SLrd\\nExiH4CpFAgMBAAECggEAK30HOr3X8eEZw+myTDi+4ngYXimhTO7ROqMgHFLvwQ9x\\nky+jecgFo7m+lxMqJRCRA92fd/NTUyeEmbspZJtdMxEHgy/Bls5jVxvkPul25O3p\\nYVrWTEHgvMa8cxK08uX8G8Mdp1IJD8c1xx9Q5wo/qdX/d72yCWexTdgwi+dn3PWV\\nDxRZGJYMmVfAL3g0OkZLRALzuqKlgRIR3AjhGFh5jzctBOjY50xcLWD+wmOVW+12\\n6s6+lnHODVr+wqnz4/DLL3Ck4gYJgOBpSsJLjs1xGELUVQ6QS/1sakOoS0P9wA0V\\nh/+YWW92/4l1Nijz/mCGoNvzH9cM0u7u+0aDi1xNoQKBgQD7lmcEeQ/33oOnRoSG\\n87jmlyvl3//7BCscu/511a/DSps/3wtqzIUWELGPLL2HPg5+/XCq4uhQhzZVFJeO\\nYyX+/CqKydxq1A23KUZd+OjZZ0kOQhRchPpoVtOL76zzvqQp1opx/h9jRI7OeJRG\\navU+pNjc8R8fukMRUMecDeIz1QKBgQDrmOso9EkAvrwYT5hU4l3YZaLlO5KXwUOh\\nOEzybYa9BabnBnKxde6ahZ7gURHMR4rU9zSi8psNqu5a+bteqquFdSVV7+UyO4/6\\n2oYH2W+tA4ZbYywxNYLwEwH6t/71JeoVygNvHbmXEr34ooJY3rn2jJ4utI3mCD3z\\ndL4Pc38EsQKBgGhFa6jk7ANVS8dWaLLt7GJVoTIC5rsIfT3JhKsdx1zvXOzZ6od3\\nAGmmvZCTgHG+/I8RR1Lr/FDz2Ubl4/J1kVfe91rSUvJLtOuGxc1Izmjcb+Di7kFy\\nM75uzfqfeVUEXFGiw3p/Uk74KR/Vxc5xofc2p1La9IVX01gn3LMG5guJAoGBAISm\\noSF6CfClc/qsNjT1D6nb8A/pruxLIO0RaiHFkWu0VvkVJFbO8/2E5qOegcrnLUAj\\nwDtPJgZYC8Slf94ZcmG+R7tPS1kxOCwiBf09bCeaKHgkKqm6W3MZALBOEPuu0VJb\\nX/ucXPa20se/mGy5WzN6kUXy20J9uYPuY2UHvqjBAoGBAPlaT4jUm5Y1ESkjq4mL\\nGQDu+ES9uRvp+W4R3FfAemvU/tuMvW0o4PAL5psHvWE6s6xRMYiYBF8E4uIJfLzF\\nFxN3jtA8w5OUyR4IsK+iu/a82+ymiVbkBQDV6vdzxwFBfk2UI7E3gENpcpmIGtl+\\n/qay++4ysNulbnYizTdd2ieJ\\n-----END PRIVATE KEY-----\"}")}
