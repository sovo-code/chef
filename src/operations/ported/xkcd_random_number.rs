// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the XKCD Random Number operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// XKCD Random Number operation
struct XkcdRandomNumberOp;

impl XkcdRandomNumberOp {
    fn transform(&self, _input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        Ok("4".to_string().into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("xkcd_random_number", self, data, max, |input, args| {
            XkcdRandomNumberOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("xkcd_random_number",3420,super::Text,super::Text).with_metadata(info!("analysis","RFC 1149.5 specifies 4 as the standard IEEE-vetted random number.",["分析"],"ABC","text"))}
