// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PGP Encrypt and Sign operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PGP Encrypt and Sign operation
///
/// Encrypts a message to a recipient and signs it with the sender's private key.
/// The implementation is available when the `pgp` feature is enabled.
struct PGPEncryptAndSign;

impl PGPEncryptAndSign {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let private_key = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let public_key = args.get(2).and_then(|v| v.as_str()).unwrap_or("");
        if private_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Private key of signer".to_string(),
                reason: "Enter the private key of the signer.".to_string(),
            });
        }
        if public_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Public key of recipient".to_string(),
                reason: "Enter the public key of the recipient.".to_string(),
            });
        }
        let password = args.get(1).and_then(Param::as_str).unwrap_or("");

        super::pgp::encrypt_and_sign(&input, private_key, password, public_key)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    private_key_of_signer: String,
    private_key_passphrase: String,
    public_key_of_recipient: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            private_key_of_signer: "".into(),
            private_key_passphrase: "".into(),
            public_key_of_recipient: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pgp_encrypt_and_sign", self, data, max, |input, args| {
            PGPEncryptAndSign.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pgp_encrypt_and_sign",4630,super::Bytes,super::Text).with_metadata(info!("crypto","PGP Encrypt and Sign with OpenPGP.",["互操作"],"Hello","text")).with_sample_args("{\"private_key_of_signer\":\"-----BEGIN PGP PRIVATE KEY BLOCK-----\\n\\nlHcEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZAAD/dgZIw3vxdfkT\\nlL4Vd4r//J652RtJaOwKnqsjL4M/zrARo7QjQ2hlZiBGaXh0dXJlIDx0ZXN0QGV4\\nYW1wbGUuaW52YWxpZD6IqAQTEwgAUBYhBGiZVvj8MdGgwWN4QuKonFaFnYuXBQJl\\nkqlAGxSAAAAAAAQADm1hbnUyLDIuNSsxLjExLDIsMQIbAwQLCQgHBBUKCQgDFgIB\\nAh4FAheAAAoJEOKonFaFnYuXQhgA/A9+aM47+kzXdYHr/mEw2egXvEIWGRRK6xge\\nqDwC7bi2AQCDJGfxfN25R2XYQpv5nsKL9dZboR6YuBzcVtsb7c1lqJx7BGWSqUAS\\nCCqGSM49AwEHAgMEAtCBmISwuBKuGO3KS7mo1lHYMfoP6zJXK6mDa38f9GNBs8vJ\\nu8VA08+G2uyuUNf6iA7AJEsKfr+WHcfKBwJD+gMBCAcAAQCK9ANFsDSxtj80q+Nc\\ngeyO2y76jogBsE5H/o+R3ZV0KBD1iJQEGBMIADwWIQRomVb4/DHRoMFjeELiqJxW\\nhZ2LlwUCZZKpQBsUgAAAAAAEAA5tYW51MiwyLjUrMS4xMSwyLDECGwwACgkQ4qic\\nVoWdi5eOTQD8ClLlD8VSb63GSuW4FUDWlKfAURuaipBeS+DcTcZRg1kA/1/xdGqg\\nz+WIh4ZJpwhx2DcWMOcNi8P1f+JDyFUU4bwn\\n=+24g\\n-----END PGP PRIVATE KEY BLOCK-----\",\"public_key_of_recipient\":\"-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\nmFIEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZtCNDaGVmIEZpeHR1\\ncmUgPHRlc3RAZXhhbXBsZS5pbnZhbGlkPoioBBMTCABQFiEEaJlW+Pwx0aDBY3hC\\n4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIsMi41KzEuMTEsMiwxAhsDBAsJ\\nCAcEFQoJCAMWAgECHgUCF4AACgkQ4qicVoWdi5dCGAD8D35ozjv6TNd1gev+YTDZ\\n6Be8QhYZFErrGB6oPALtuLYBAIMkZ/F83blHZdhCm/mewov11luhHpi4HNxW2xvt\\nzWWouFYEZZKpQBIIKoZIzj0DAQcCAwQC0IGYhLC4Eq4Y7cpLuajWUdgx+g/rMlcr\\nqYNrfx/0Y0Gzy8m7xUDTz4ba7K5Q1/qIDsAkSwp+v5Ydx8oHAkP6AwEIB4iUBBgT\\nCAA8FiEEaJlW+Pwx0aDBY3hC4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIs\\nMi41KzEuMTEsMiwxAhsMAAoJEOKonFaFnYuXjk0A/ApS5Q/FUm+txkrluBVA1pSn\\nwFEbmoqQXkvg3E3GUYNZAP9f8XRqoM/liIeGSacIcdg3FjDnDYvD9X/iQ8hVFOG8\\nJw==\\n=BVfR\\n-----END PGP PUBLIC KEY BLOCK-----\"}").variable_output()}
