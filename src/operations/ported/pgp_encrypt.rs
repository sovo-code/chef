// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PGP Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PGP Encrypt operation
///
/// Encrypts a message using the recipient's PGP public key.
/// The implementation is available when the `pgp` feature is enabled.
struct PGPEncrypt;

impl PGPEncrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let public_key = args.first().and_then(|v| v.as_str()).unwrap_or("");
        if public_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Public key of recipient".to_string(),
                reason: "Enter the public key of the recipient.".to_string(),
            });
        }

        super::pgp::encrypt(&input, public_key)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    public_key_of_recipient: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            public_key_of_recipient: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pgp_encrypt", self, data, max, |input, args| {
            PGPEncrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pgp_encrypt",4610,super::Bytes,super::Text).with_metadata(info!("crypto","PGP Encrypt with OpenPGP.",["互操作"],"Hello","text")).with_sample_args("{\"public_key_of_recipient\":\"-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\nmFIEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZtCNDaGVmIEZpeHR1\\ncmUgPHRlc3RAZXhhbXBsZS5pbnZhbGlkPoioBBMTCABQFiEEaJlW+Pwx0aDBY3hC\\n4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIsMi41KzEuMTEsMiwxAhsDBAsJ\\nCAcEFQoJCAMWAgECHgUCF4AACgkQ4qicVoWdi5dCGAD8D35ozjv6TNd1gev+YTDZ\\n6Be8QhYZFErrGB6oPALtuLYBAIMkZ/F83blHZdhCm/mewov11luhHpi4HNxW2xvt\\nzWWouFYEZZKpQBIIKoZIzj0DAQcCAwQC0IGYhLC4Eq4Y7cpLuajWUdgx+g/rMlcr\\nqYNrfx/0Y0Gzy8m7xUDTz4ba7K5Q1/qIDsAkSwp+v5Ydx8oHAkP6AwEIB4iUBBgT\\nCAA8FiEEaJlW+Pwx0aDBY3hC4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIs\\nMi41KzEuMTEsMiwxAhsMAAoJEOKonFaFnYuXjk0A/ApS5Q/FUm+txkrluBVA1pSn\\nwFEbmoqQXkvg3E3GUYNZAP9f8XRqoM/liIeGSacIcdg3FjDnDYvD9X/iQ8hVFOG8\\nJw==\\n=BVfR\\n-----END PGP PUBLIC KEY BLOCK-----\"}").variable_output()}
