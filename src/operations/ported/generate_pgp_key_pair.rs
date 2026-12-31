// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate PGP Key Pair operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Generate PGP Key Pair operation
///
/// Generates a new public/private PGP key pair. Supports RSA and ECC key types.
/// The implementation is available when the `pgp` feature is enabled.
struct GeneratePGPKeyPair;

impl GeneratePGPKeyPair {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        {
            let key_type = args.first().and_then(Param::as_str).unwrap_or("RSA-2048");
            let password = args.get(1).and_then(Param::as_str).unwrap_or("");
            let name = args.get(2).and_then(Param::as_str).unwrap_or("");
            let email = args.get(3).and_then(Param::as_str).unwrap_or("");
            let (public, private) = super::pgp::generate(key_type, password, name, email)
                .map_err(|error| Failure::ProcessingError(error.to_string()))?;
            serde_json::to_vec_pretty(&serde_json::json!({
                "publicKey": String::from_utf8_lossy(&public),
                "privateKey": String::from_utf8_lossy(&private)
            }))
            .map_err(|error| Failure::ProcessingError(error.to_string()))
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum KeyTypeChoice {
    #[serde(rename = "RSA-2048")]
    V0,
    #[serde(rename = "RSA-4096")]
    V1,
    #[serde(rename = "ECC-256")]
    V2,
    #[serde(rename = "ECC-384")]
    V3,
    #[serde(rename = "ECC-521")]
    V4,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key_type: KeyTypeChoice,
    password_optional: String,
    name_optional: String,
    email_optional: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key_type: KeyTypeChoice::V0,
            password_optional: "".into(),
            name_optional: "".into(),
            email_optional: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_pgp_key_pair", self, data, max, |input, args| {
            GeneratePGPKeyPair.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_pgp_key_pair",4600,super::Bytes,super::Text).with_metadata(info!("crypto","Generate PGP Key Pair with OpenPGP.",["互操作"],"Hello","text")).with_sample_args("{\"key_type\":\"ECC-256\"}").variable_output()}
