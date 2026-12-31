// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate UUID operation.
 * -----------------------------------------------------------------------------
 */

use uuid::Uuid;

use super::{Failure, Param};

/// Generate UUID operation
///
/// Generates an RFC 4122 compliant Universally Unique Identifier (UUID) v4.
struct GenerateUUID;

impl GenerateUUID {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let version = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("v4")
            .to_lowercase();

        if version != "v4" && version != "4" {
            return Err(Failure::InvalidArgument {
                name: "Version".to_string(),
                reason: "Only UUID v4 (random) is supported".to_string(),
            });
        }

        let id = Uuid::new_v4();
        Ok(id.to_string().into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum VersionChoice {
    #[serde(rename = "v4")]
    V0,
    #[serde(rename = "4")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    version: VersionChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            version: VersionChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_uuid", self, data, max, |input, args| {
            GenerateUUID.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_uuid",4230,super::Bytes,super::Text).with_metadata(info!("generate","Generates an RFC 4122 compliant Universally Unique Identifier (UUID), also known as a Globally Unique Identifier (GUID). Only UUID v4 (random) is supported.",["生成"],"ABC","text")).variable_output().with_sample_args("{}")}
