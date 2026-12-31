// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PGP Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PGP Decrypt operation
///
/// Decrypts a PGP-encrypted message using the recipient's private key.
/// The implementation is available when the `pgp` feature is enabled.
struct PGPDecrypt;

impl PGPDecrypt {
    fn transform(&self, input: Vec<u8>, max: usize, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let private_key = args.first().and_then(|v| v.as_str()).unwrap_or("");
        if private_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Private key of recipient".to_string(),
                reason: "Enter the private key of the recipient.".to_string(),
            });
        }
        let password = args.get(1).and_then(Param::as_str).unwrap_or("");

        super::pgp::decrypt(&input, max, private_key, password, None)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    private_key_of_recipient: String,
    private_key_passphrase: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            private_key_of_recipient: "".into(),
            private_key_passphrase: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pgp_decrypt", self, data, max, |input, args| {
            PGPDecrypt.transform(input, max, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pgp_decrypt",4620,super::Bytes,super::Bytes).with_metadata(info!("crypto","PGP Decrypt with OpenPGP.",["互操作"],"-----BEGIN PGP MESSAGE-----\n\nhH4DgXxM+wakMnISAgMEeygu0Mk3rCr1AjO/zD4+W9Y/glxnl5w82reiWs9rUzpl\nI87hqdaz6/fK4D1w/yFjpJEChnF21pDExPnUgwvOjjATYN8zZOiWjPFd8Q9behc/\n8F+evpzCqOOaIfiZqhAX5P9Py3QIb/VYn6FdtdyNZHPSRQEsUtPAxKoZeO2yHqtR\nATmY7ERaAxm2JLYdVrsJxSX/6F8z/QRTis/zm0lKMzwCMP1IuTtu5SVy67pdGcQC\n7N+MJVON8g==\n=HZHg\n-----END PGP MESSAGE-----","text")).with_sample_args("{\"private_key_of_recipient\":\"-----BEGIN PGP PRIVATE KEY BLOCK-----\\n\\nlHcEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZAAD/dgZIw3vxdfkT\\nlL4Vd4r//J652RtJaOwKnqsjL4M/zrARo7QjQ2hlZiBGaXh0dXJlIDx0ZXN0QGV4\\nYW1wbGUuaW52YWxpZD6IqAQTEwgAUBYhBGiZVvj8MdGgwWN4QuKonFaFnYuXBQJl\\nkqlAGxSAAAAAAAQADm1hbnUyLDIuNSsxLjExLDIsMQIbAwQLCQgHBBUKCQgDFgIB\\nAh4FAheAAAoJEOKonFaFnYuXQhgA/A9+aM47+kzXdYHr/mEw2egXvEIWGRRK6xge\\nqDwC7bi2AQCDJGfxfN25R2XYQpv5nsKL9dZboR6YuBzcVtsb7c1lqJx7BGWSqUAS\\nCCqGSM49AwEHAgMEAtCBmISwuBKuGO3KS7mo1lHYMfoP6zJXK6mDa38f9GNBs8vJ\\nu8VA08+G2uyuUNf6iA7AJEsKfr+WHcfKBwJD+gMBCAcAAQCK9ANFsDSxtj80q+Nc\\ngeyO2y76jogBsE5H/o+R3ZV0KBD1iJQEGBMIADwWIQRomVb4/DHRoMFjeELiqJxW\\nhZ2LlwUCZZKpQBsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMSwyLDECGwwACgkQ4qic\\nVoWdi5eOTQD8ClLlD8VSb63GSuW4FUDWlKfAURuaipBeS+DcTcZRg1kA/1/xdGqg\\nz+WIh4ZJpwhx2DcWMOcNi8P1f+JDyFUU4bwn\\n=+24g\\n-----END PGP PRIVATE KEY BLOCK-----\"}")}
