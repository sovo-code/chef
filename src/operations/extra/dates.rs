use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromUnixTimestamp {
    unit: TimeUnit,
}
impl Default for FromUnixTimestamp {
    fn default() -> Self {
        Self {
            unit: TimeUnit::Seconds,
        }
    }
}
inventory::submit! {Registration::new::<FromUnixTimestamp>("from_unix_timestamp",670,Text,Text).with_metadata(info!("datetime","Render a Unix timestamp as RFC 3339 UTC.",["时间戳"],"0","text"))}
impl Operation for FromUnixTimestamp {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_unix_timestamp(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToUnixTimestamp {
    unit: TimeUnit,
}
impl Default for ToUnixTimestamp {
    fn default() -> Self {
        Self {
            unit: TimeUnit::Seconds,
        }
    }
}
inventory::submit! {Registration::new::<ToUnixTimestamp>("to_unix_timestamp",680,Text,Text).with_metadata(info!("datetime","Convert an RFC 3339 datetime to a Unix timestamp.",["时间戳"],"1970-01-01T08:00:00+08:00","text"))}
impl Operation for ToUnixTimestamp {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_unix_timestamp(data, max, self)
    }
}
simple_op!(
    UnixTimestampToWindowsFiletime,
    "unix_timestamp_to_windows_filetime",
    info!(
        "datetime",
        "Convert Unix seconds to Windows FILETIME ticks.",
        ["时间戳"],
        "0",
        "text"
    ),
    690,
    Text,
    Text,
    unix_timestamp_to_windows_filetime
);
simple_op!(
    WindowsFiletimeToUnixTimestamp,
    "windows_filetime_to_unix_timestamp",
    info!(
        "datetime",
        "Convert FILETIME ticks to whole Unix seconds.",
        ["时间戳"],
        "116444736000000000",
        "text"
    ),
    700,
    Text,
    Text,
    windows_filetime_to_unix_timestamp
);

use chrono::{DateTime, SecondsFormat};
#[derive(Serialize, Deserialize, JsonSchema)]
enum TimeUnit {
    Seconds,
    Milliseconds,
}
fn seconds(d: &[u8]) -> Result<i64> {
    utf8(d)?.trim().parse().map_err(bad)
}
fn from_unix_timestamp(d: Vec<u8>, m: usize, a: &FromUnixTimestamp) -> Result<Vec<u8>> {
    let t = seconds(&d)?;
    let date = match a.unit {
        TimeUnit::Seconds => DateTime::from_timestamp(t, 0),
        TimeUnit::Milliseconds => DateTime::from_timestamp_millis(t),
    }
    .ok_or_else(|| bad("Time out of range"))?;
    output(date.to_rfc3339_opts(SecondsFormat::AutoSi, true), m)
}
fn to_unix_timestamp(d: Vec<u8>, m: usize, a: &ToUnixTimestamp) -> Result<Vec<u8>> {
    let date = DateTime::parse_from_rfc3339(utf8(&d)?.trim()).map_err(bad)?;
    output(
        match a.unit {
            TimeUnit::Seconds => date.timestamp(),
            TimeUnit::Milliseconds => date.timestamp_millis(),
        }
        .to_string(),
        m,
    )
}
const OFFSET: i128 = 11644473600;
const TICKS: i128 = 10_000_000;
fn unix_timestamp_to_windows_filetime(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let n = u64::try_from((i128::from(seconds(&d)?) + OFFSET) * TICKS).map_err(bad)?;
    output(n.to_string(), m)
}
fn windows_filetime_to_unix_timestamp(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let n = utf8(&d)?.trim().parse::<u64>().map_err(bad)?;
    output((i128::from(n) / TICKS - OFFSET).to_string(), m)
}
