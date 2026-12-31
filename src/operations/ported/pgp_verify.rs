// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PGP Verify operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PGP Verify operation
///
/// Verifies a PGP-signed message using the signer's public key.
/// The implementation is available when the `pgp` feature is enabled.
struct PGPVerify;

impl PGPVerify {
    fn transform(&self, input: Vec<u8>, max: usize, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let public_key = args.first().and_then(|v| v.as_str()).unwrap_or("");
        if public_key.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Public key of signer".to_string(),
                reason: "Enter the public key of the signer.".to_string(),
            });
        }

        super::pgp::verify(&input, max, public_key)
            .map_err(|error| Failure::ProcessingError(error.to_string()))
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    public_key_of_signer: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            public_key_of_signer: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("pgp_verify", self, data, max, |input, args| {
            PGPVerify.transform(input, max, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pgp_verify",4650,super::Bytes,super::Bytes).with_metadata(info!("crypto","PGP Verify with OpenPGP.",["互操作"],"-----BEGIN PGP MESSAGE-----\n\nowGbwMvMwCH8aMWcsNa53dMZ1wglsWek5uTkG5qmTlrp4AFidkxkYRDmYLAUU2TJ\nmBn244/hxQUHkyucYHpYmUAqpUUaGICAhYEvNzGv1EjHSM9U21DP0FDHSMeQgYtT\nAKZadxYjw7P7MwWPuvHk7LtWlfCzM6TH+QaPrFbyknv9mW+nSe/8vYrhf9zLY9Zu\nwkqnAoysH9479qv2yV5PzeWbnWsvlFXvXL1K8TIA\n=78Vg\n-----END PGP MESSAGE-----","text")).with_sample_args("{\"public_key_of_signer\":\"-----BEGIN PGP PUBLIC KEY BLOCK-----\\n\\nmFIEZZKpQBMIKoZIzj0DAQcCAwSVqmRtAVO6g+CZL+712PPZHLN4wC3PkF+TDec3\\nJCoYOlv/IawuU4CsR33eqlv8Fr4XjMSSCoZbcvDW9QHRQXoZtCNDaGVmIEZpeHR1\\ncmUgPHRlc3RAZXhhbXBsZS5pbnZhbGlkPoioBBMTCABQFiEEaJlW+Pwx0aDBY3hC\\n4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIsMi41KzEuMTEsMiwxAhsDBAsJ\\nCAcEFQoJCAMWAgECHgUCF4AACgkQ4qicVoWdi5dCGAD8D35ozjv6TNd1gev+YTDZ\\n6Be8QhYZFErrGB6oPALtuLYBAIMkZ/F83blHZdhCm/mewov11luhHpi4HNxW2xvt\\nzWWouFYEZZKpQBIIKoZIzj0DAQcCAwQC0IGYhLC4Eq4Y7cpLuajWUdgx+g/rMlcr\\nqYNrfx/0Y0Gzy8m7xUDTz4ba7K5Q1/qIDsAkSwp+v5Ydx8oHAkP6AwEIB4iUBBgT\\nCAA8FiEEaJlW+Pwx0aDBY3hC4qicVoWdi5cFAmWSqUAbFIAAAAAABAAObWFudTIs\\nMi41KzEuMTEsMiwxAhsMAAoJEOKonFaFnYuXjk0A/ApS5Q/FUm+txkrluBVA1pSn\\nwFEbmoqQXkvg3E3GUYNZAP9f8XRqoM/liIeGSacIcdg3FjDnDYvD9X/iQ8hVFOG8\\nJw==\\n=BVfR\\n-----END PGP PUBLIC KEY BLOCK-----\"}")}
