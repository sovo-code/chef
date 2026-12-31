// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PGP Decrypt and Verify operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PGP Decrypt and Verify operation
///
/// Decrypts and verifies a PGP signed+encrypted message.
/// The implementation is available when the `pgp` feature is enabled.
struct PGPDecryptAndVerify;

impl PGPDecryptAndVerify {
    fn transform(&self, input: Vec<u8>, max: usize, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let public_key = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let private_key = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
        if public_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Public key of signer".to_string(),
                reason: "Enter the public key of the signer.".to_string(),
            });
        }
        if private_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Private key of recipient".to_string(),
                reason: "Enter the private key of the recipient.".to_string(),
            });
        }
        let password = args.get(2).and_then(Param::as_str).unwrap_or("");

        super::pgp::decrypt(&input, max, private_key, password, Some(public_key))
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    public_key_of_signer: String,
    private_key_of_recipient: String,
    private_key_password: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            public_key_of_signer: "".into(),
            private_key_of_recipient: "".into(),
            private_key_password: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pgp_decrypt_and_verify", self, data, max, |input, args| {
            PGPDecryptAndVerify.transform(input, max, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pgp_decrypt_and_verify",4640,super::Bytes,super::Bytes).with_metadata(info!("crypto","PGP Decrypt and Verify with OpenPGP.",["互操作"],"-----BEGIN PGP MESSAGE-----\n\nhH4DgXxM+wakMnISAgMEo4zVcGcFUvn0E/0qZ+cw4yWkTAluFJ+QYn0OeviLLlAu\nP2lfwaSwiZ6RooE+uMg49j1/LxshF9UkvkRQ7mH6fjD2+M8Lkxwl9qR4NSZXXDpY\nPY/F2KL8diTc1vA9IEaKQkeKW+ScNSGf0HUpz8zTN9TSwBsBzfmt/41z8YwkUnc2\nq81pUdB+9gUk0GVXfYuKC832RHyRKfUJ2ReocPsAaT+dH+eI7ymtJIg77hdNjIwK\nk+wy/3N1sluqsI7XAn8sDScjPHgH5Jqeyv9izsdwP0aa7Ef5dsXQ/gIwDtAdLfRO\nfkTUyvuIod2d/MXBrONXhzjy1xB0cNuExjAvREyFi2xejMKkzGRBp1gHKck2b+2z\nxuYIlq1D5/gUWB43PYHYQChQRKZY9AFxcujnSvRO9Zo2+K7fXRJcEgR9cM9r6ZXU\n7CE+Gj5LK3DEtDuVvy4=\n=nOPZ\n-----END PGP MESSAGE-----","text")).with_sample_args("{\"public_key_of_signer\":\"-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\nmFIEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZtCNDaGVmIEZpeHR1\\ncmUgPHRlc3RAZXhhbXBsZS5pbnZhbGlkPoioBBMTCABQFiEEaJlW+Pwx0aDBY3hC\\n4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIsMi41KzEuMTEsMiwxAhsDBAsJ\\nCAcEFQoJCAMWAgECHgUCF4AACgkQ4qicVoWdi5dCGAD8D35ozjv6TNd1gev+YTDZ\\n6Be8QhYZFErrGB6oPALtuLYBAIMkZ/F83blHZdhCm/mewov11luhHpi4HNxW2xvt\\nzWWouFYEZZKpQBIIKoZIzj0DAQcCAwQC0IGYhLC4Eq4Y7cpLuajWUdgx+g/rMlcr\\nqYNrfx/0Y0Gzy8m7xUDTz4ba7K5Q1/qIDsAkSwp+v5Ydx8oHAkP6AwEIB4iUBBgT\\nCAA8FiEEaJlW+Pwx0aDBY3hC4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIs\\nMi41KzEuMTEsMiwxAhsMAAoJEOKonFaFnYuXjk0A/ApS5Q/FUm+txkrluBVA1pSn\\nwFEbmoqQXkvg3E3GUYNZAP9f8XRqoM/liIeGSacIcdg3FjDnDYvD9X/iQ8hVFOG8\\nJw==\\n=BVfR\\n-----END PGP PUBLIC KEY BLOCK-----\",\"private_key_of_recipient\":\"-----BEGIN PGP PRIVATE KEY BLOCK-----\\n\\nlHcEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZAAD/dgZIw3vxdfkT\\nlL4Vd4r//J652RtJaOwKnqsjL4M/zrARo7QjQ2hlZiBGaXh0dXJlIDx0ZXN0QGV4\\nYW1wbGUuaW52YWxpZD6IqAQTEwgAUBYhBGiZVvj8MdGgwWN4QuKonFaFnYuXBQJl\\nkqlAGxSAAAAAAAQADm1hbnUyLDIuNSsxLjExLDIsMQIbAwQLCQgHBBUKCQgDFgIB\\nAh4FAheAAAoJEOKonFaFnYuXQhgA/A9+aM47+kzXdYHr/mEw2egXvEIWGRRK6xge\\nqDwC7bi2AQCDJGfxfN25R2XYQpv5nsKL9dZboR6YuBzcVtsb7c1lqJx7BGWSqUAS\\nCCqGSM49AwEHAgMEAtCBmISwuBKuGO3KS7mo1lHYMfoP6zJXK6mDa38f9GNBs8vJ\\nu8VA08+G2uyuUNf6iA7AJEsKfr+WHcfKBwJD+gMBCAcAAQCK9ANFsDSxtj80q+Nc\\ngeyO2y76jogBsE5H/o+R3ZV0KBD1iJQEGBMIADwWIQRomVb4/DHRoMFjeELiqJxW\\nhZ2LlwUCZZKpQBsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMSwyLDECGwwACgkQ4qic\\nVoWdi5eOTQD8ClLlD8VSb63GSuW4FUDWlKfAURuaipBeS+DcTcZRg1kA/1/xdGqg\\nz+WIh4ZJpwhx2DcWMOcNi8P1f+JDyFUU4bwn\\n=+24g\\n-----END PGP PRIVATE KEY BLOCK-----\"}")}
