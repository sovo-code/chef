// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Fernet Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use fernet::Fernet;

use super::{Failure, Param};

/// Fernet Encrypt operation
///
/// Encrypts data to Fernet format using a base64url-encoded 32-byte key.
/// Fernet uses 128-bit AES-CBC with PKCS7 padding and HMAC-SHA256 for authentication.
struct FernetEncrypt;

impl FernetEncrypt {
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

        let token = f.encrypt(&input);
        Ok(token.into_bytes())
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
        super::apply("fernet_encrypt", self, data, max, |input, args| {
            FernetEncrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("fernet_encrypt",4390,super::Bytes,super::Text).with_metadata(info!("crypto","Apply Fernet Encrypt to local data.",["互操作"],"Hello","text")).variable_output().with_sample_args("{\"key\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}")}
