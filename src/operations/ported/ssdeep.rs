// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SSDEEP operation.
 * -----------------------------------------------------------------------------
 */

use fuzzyhash::FuzzyHash;

use super::{Failure, Param};

/// SSDEEP fuzzy hash operation
///
/// SSDEEP is a program for computing context triggered piecewise hashes (CTPH).
/// Also called fuzzy hashes, CTPH can match inputs that have homologies.
/// SSDEEP hashes are widely used for simple identification purposes (e.g. in VirusTotal).
struct SsdeepTransform;

impl SsdeepTransform {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        Ok(FuzzyHash::new(input).to_string().into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("ssdeep", self, data, max, |input, args| {
            SsdeepTransform.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ssdeep",3780,super::Bytes,super::Text).with_metadata(info!("analysis","Apply SSDEEP to local input.",["分析"],"ABC","text"))}
