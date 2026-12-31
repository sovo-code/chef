// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Get Time operation.
 * -----------------------------------------------------------------------------
 */

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{Failure, Param};

/// Get Time operation
///
/// Returns the current Unix timestamp in the chosen granularity.
struct GetTime;

fn timestamp_value(duration: Duration, granularity: &str) -> Result<u128, Failure> {
    match granularity {
        "Nanoseconds (ns)" => Ok(duration.as_nanos()),
        "Microseconds (us)" => Ok(duration.as_micros()),
        "Milliseconds (ms)" => Ok(duration.as_millis()),
        "Seconds (s)" => Ok(duration.as_secs() as u128),
        other => Err(Failure::InvalidArgument {
            name: "Granularity".to_string(),
            reason: format!("Unknown granularity: {}", other),
        }),
    }
}

impl GetTime {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let granularity = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("Milliseconds (ms)");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| Failure::ProcessingError(e.to_string()))?;

        let value = timestamp_value(now, granularity)?;

        Ok(value.to_string().into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum GranularityChoice {
    #[serde(rename = "Seconds (s)")]
    V0,
    #[serde(rename = "Milliseconds (ms)")]
    V1,
    #[serde(rename = "Microseconds (us)")]
    V2,
    #[serde(rename = "Nanoseconds (ns)")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    granularity: GranularityChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            granularity: GranularityChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("get_time", self, data, max, |input, args| {
            GetTime.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("get_time",4250,super::Bytes,super::Text).with_metadata(info!("datetime","Apply Get Time to local input.",["时间"],"ABC","text")).variable_output().with_sample_args("{}")}
