use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseDatetime {
    preset: DatePreset,
    input_format: String,
    timezone: String,
}
impl Default for ParseDatetime {
    fn default() -> Self {
        Self {
            preset: DatePreset::Custom,
            input_format: "DD/MM/YYYY HH:mm:ss".into(),
            timezone: "UTC".into(),
        }
    }
}
inventory::submit! {Registration::new::<ParseDatetime>("parse_datetime",1950,Text,Text).with_metadata(info!("datetime","Parse civil time and normalize to UTC.",["时间"],"01/01/1970 00:00:00","text"))}
impl Operation for ParseDatetime {
    fn validate(&self) -> Result<()> {
        self.preset.validate(&self.input_format)?;
        zone(&self.timezone).map(drop)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_datetime(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct TranslateDatetimeFormat {
    preset: DatePreset,
    input_format: String,
    timezone: String,
    output_format: String,
    output_timezone: String,
}
impl Default for TranslateDatetimeFormat {
    fn default() -> Self {
        Self {
            preset: DatePreset::Custom,
            input_format: "DD/MM/YYYY HH:mm:ss".into(),
            timezone: "UTC".into(),
            output_format: "YYYY-MM-DD HH:mm:ss".into(),
            output_timezone: "UTC".into(),
        }
    }
}
inventory::submit! {Registration::new::<TranslateDatetimeFormat>("translate_datetime_format",1960,Text,Text).with_metadata(info!("datetime","Translate date formats with fixed UTC offsets.",["时间"],"01/01/1970 00:00:00","text"))}
impl Operation for TranslateDatetimeFormat {
    fn validate(&self) -> Result<()> {
        self.preset.validate(&self.input_format)?;
        fmt(&self.output_format)?;
        zone(&self.timezone)?;
        zone(&self.output_timezone).map(drop)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        translate_datetime_format(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DatetimeDelta {
    preset: DatePreset,
    input_format: String,
    operation: TimeOp,
    days: u32,
    hours: u32,
    minutes: u32,
    seconds: u32,
}
impl Default for DatetimeDelta {
    fn default() -> Self {
        Self {
            preset: DatePreset::Custom,
            input_format: "DD/MM/YYYY HH:mm:ss".into(),
            operation: TimeOp::Add,
            days: 0,
            hours: 0,
            minutes: 0,
            seconds: 0,
        }
    }
}
inventory::submit! {Registration::new::<DatetimeDelta>("datetime_delta",1970,Text,Text).with_metadata(info!("datetime","Add or subtract a duration from a date.",["时间"],"01/01/1970 00:00:00","text"))}
impl Operation for DatetimeDelta {
    fn validate(&self) -> Result<()> {
        self.preset.validate(&self.input_format)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        datetime_delta(data, max, self)
    }
}
simple_op!(
    HaversineDistance,
    "haversine_distance",
    info!(
        "analysis",
        "Measure great-circle distance in metres.",
        ["距离"],
        "0,0,0,0",
        "text"
    ),
    1980,
    Text,
    Text,
    haversine_distance
);

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, SecondsFormat, TimeDelta, TimeZone};
#[derive(Serialize, Deserialize, JsonSchema)]
enum DatePreset {
    Custom,
    #[serde(rename = "ISO 8601")]
    Iso,
}
impl DatePreset {
    fn validate(&self, pattern: &str) -> Result<()> {
        if matches!(self, Self::Custom) {
            fmt(pattern)?;
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum TimeOp {
    Add,
    Subtract,
}
fn zone(s: &str) -> Result<FixedOffset> {
    if matches!(s, "UTC" | "Z" | "GMT") {
        return Ok(FixedOffset::east_opt(0).unwrap());
    }
    s.parse::<FixedOffset>().map_err(arg)
}
fn fmt(s: &str) -> Result<String> {
    if s.len() > 200 || s.is_empty() {
        return Err(arg("Expected a date pattern of 1 to 200 characters"));
    }
    let mut remaining = s;
    let mut out = String::new();
    while !remaining.is_empty() {
        if let Some((key, v)) = [
            ("YYYY", "%Y"),
            ("MMMM", "%B"),
            ("dddd", "%A"),
            ("MMM", "%b"),
            ("ddd", "%a"),
            ("YY", "%y"),
            ("MM", "%m"),
            ("DD", "%d"),
            ("HH", "%H"),
            ("mm", "%M"),
            ("ss", "%S"),
            ("SSS", "%3f"),
            ("Z", "%:z"),
        ]
        .into_iter()
        .find(|(k, _)| remaining.starts_with(k))
        {
            out.push_str(v);
            remaining = &remaining[key.len()..]
        } else {
            let ch = remaining.chars().next().unwrap();
            if ch == '%' || ch.is_alphabetic() && ch != 'T' {
                return Err(arg("Unsupported date pattern token"));
            }
            out.push(ch);
            remaining = &remaining[ch.len_utf8()..]
        }
    }
    Ok(out)
}
fn parse(d: &[u8], preset: &DatePreset, format: &str, tz: &str) -> Result<DateTime<FixedOffset>> {
    let s = utf8(d)?.trim();
    if matches!(preset, DatePreset::Iso) {
        return DateTime::parse_from_rfc3339(s).map_err(bad);
    }
    let f = fmt(format)?;
    if f.contains("%:z") {
        return DateTime::parse_from_str(s, &f).map_err(bad);
    }
    let date = if f.contains("%H") {
        NaiveDateTime::parse_from_str(s, &f).map_err(bad)?
    } else {
        NaiveDate::parse_from_str(s, &f)
            .map_err(bad)?
            .and_hms_opt(0, 0, 0)
            .unwrap()
    };
    zone(tz)?
        .from_local_datetime(&date)
        .single()
        .ok_or_else(|| bad("Time out of range"))
}
fn parse_datetime(d: Vec<u8>, m: usize, a: &ParseDatetime) -> Result<Vec<u8>> {
    output(
        parse(&d, &a.preset, &a.input_format, &a.timezone)?
            .to_utc()
            .to_rfc3339_opts(SecondsFormat::AutoSi, true),
        m,
    )
}
fn translate_datetime_format(d: Vec<u8>, m: usize, a: &TranslateDatetimeFormat) -> Result<Vec<u8>> {
    let t = parse(&d, &a.preset, &a.input_format, &a.timezone)?
        .with_timezone(&zone(&a.output_timezone)?);
    output(t.format(&fmt(&a.output_format)?).to_string(), m)
}
fn datetime_delta(d: Vec<u8>, m: usize, a: &DatetimeDelta) -> Result<Vec<u8>> {
    let date = parse(&d, &a.preset, &a.input_format, "UTC")?;
    let secs =
        a.days as i64 * 86400 + a.hours as i64 * 3600 + a.minutes as i64 * 60 + a.seconds as i64;
    let delta = TimeDelta::try_seconds(if matches!(a.operation, TimeOp::Add) {
        secs
    } else {
        -secs
    })
    .ok_or_else(|| bad("Duration out of range"))?;
    let result = date
        .checked_add_signed(delta)
        .ok_or_else(|| bad("Time out of range"))?;
    output(
        if matches!(a.preset, DatePreset::Iso) {
            result.to_rfc3339_opts(SecondsFormat::AutoSi, true)
        } else {
            result.format(&fmt(&a.input_format)?).to_string()
        },
        m,
    )
}
fn haversine_distance(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let points = utf8(&d)?
        .split(',')
        .take(5)
        .map(|x| x.trim().parse::<f64>().map_err(bad))
        .collect::<Result<Vec<_>>>()?;
    let [a, b, c, e] = points.as_slice() else {
        return Err(bad("Expected lat1,lon1,lat2,lon2"));
    };
    if ![a, c].iter().all(|v| v.abs() <= 90.) || ![b, e].iter().all(|v| v.abs() <= 180.) {
        return Err(bad("Coordinates out of range"));
    }
    let h = ((c - a).to_radians() / 2.).sin().powi(2)
        + a.to_radians().cos() * c.to_radians().cos() * ((e - b).to_radians() / 2.).sin().powi(2);
    output((12742000. * h.clamp(0., 1.).sqrt().asin()).to_string(), m)
}
