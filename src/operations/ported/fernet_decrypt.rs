// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Fernet Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use fernet::Fernet;

use super::{Failure, Param};

/// Fernet Decrypt operation
///
/// Decrypts a Fernet-encoded message using a base64url-encoded 32-byte key.
/// Fernet uses 128-bit AES-CBC with PKCS7 padding and HMAC-SHA256 for authentication.
struct FernetDecrypt;

impl FernetDecrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|a| a.as_str()).unwrap_or("");

        if key_str.is_empty() {
            return Err(Failure::InvalidInput(
                "Secret must be 32 url-safe base64-encoded bytes.".to_string(),
            ));
        }

        let f = Fernet::new(key_str).ok_or_else(|| {
            Failure::InvalidInput("Secret must be 32 url-safe base64-encoded bytes.".to_string())
        })?;

        let token = String::from_utf8_lossy(&input).trim().to_string();

        if token.is_empty() {
            return Err(Failure::InvalidInput("Invalid version".to_string()));
        }

        let plaintext = f
            .decrypt(&token)
            .map_err(|e| Failure::ProcessingError(format!("Fernet decryption failed: {}", e)))?;

        Ok(plaintext)
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
}
impl Default for Params {
    fn default() -> Self {
        Self { key: "".into() }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("fernet_decrypt", self, data, max, |input, args| {
            FernetDecrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("fernet_decrypt",4400,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply Fernet Decrypt to local data.",["互操作"],"gAAAAABrNbJ-u1z7vgC482VwRq8GrCLZ8jP3i6nvmTPCcHc-BvW20p06gBOt5_9QWtmaMw_0IowWNtXOD59gzaUM1RSr_gvXLg==","text")).with_sample_args("{\"key\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}")}
