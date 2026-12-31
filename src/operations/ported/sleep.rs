// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Sleep operation.
 * -----------------------------------------------------------------------------
 */

use std::{thread, time::Duration};

use super::{Failure, Param};

/// Sleep operation
struct Sleep;

impl Sleep {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let ms = args.first().and_then(|a| a.as_f64()).unwrap_or(1000.0) as u64;
        thread::sleep(Duration::from_millis(ms));
        Ok(input)
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 0, max = 60000))]
    time_ms: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { time_ms: 1000 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=60000).contains(&self.time_ms) {
            return Err(super::invalid("time_ms outside 0..60000"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sleep", self, data, max, |input, args| {
            Sleep.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sleep",4830,super::Bytes,super::Bytes).with_metadata(info!("datetime","Delay execution by up to 60 seconds and return the original bytes.",["互操作"],"Hello","text")).with_sample_args("{\"time_ms\":1}")}
