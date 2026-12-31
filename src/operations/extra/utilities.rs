use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SetUnion {
    #[schemars(length(min = 1))]
    sample_delimiter: String,
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for SetUnion {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<SetUnion>("set_union",1310,Text,Text).with_metadata(info!("text","Collect distinct items from sets.",["集合"],"a,b\n\nb,c","text"))}
impl Operation for SetUnion {
    fn validate(&self) -> Result<()> {
        separators(&self.sample_delimiter, &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        set_union(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SetIntersection {
    #[schemars(length(min = 1))]
    sample_delimiter: String,
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for SetIntersection {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<SetIntersection>("set_intersection",1320,Text,Text).with_metadata(info!("text","Keep shared set members.",["集合"],"a,b\n\nb,c","text"))}
impl Operation for SetIntersection {
    fn validate(&self) -> Result<()> {
        separators(&self.sample_delimiter, &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        set_intersection(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SetDifference {
    #[schemars(length(min = 1))]
    sample_delimiter: String,
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for SetDifference {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<SetDifference>("set_difference",1330,Text,Text).with_metadata(info!("text","Keep members unique to the first set.",["集合"],"a,b\n\nb,c","text"))}
impl Operation for SetDifference {
    fn validate(&self) -> Result<()> {
        separators(&self.sample_delimiter, &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        set_difference(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SymmetricDifference {
    #[schemars(length(min = 1))]
    sample_delimiter: String,
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for SymmetricDifference {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<SymmetricDifference>("symmetric_difference",1340,Text,Text).with_metadata(info!("text","Keep items occurring in an odd number of sets.",["集合"],"a,b\n\nb,c","text"))}
impl Operation for SymmetricDifference {
    fn validate(&self) -> Result<()> {
        separators(&self.sample_delimiter, &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        symmetric_difference(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct PadLines {
    position: Position,
    length: usize,
    #[schemars(length(min = 1, max = 1))]
    character: String,
}
impl Default for PadLines {
    fn default() -> Self {
        Self {
            position: Position::Start,
            length: 5,
            character: " ".into(),
        }
    }
}
inventory::submit! {Registration::new::<PadLines>("pad_lines",1460,Text,Text).with_metadata(info!("text","Pad each line to a chosen character count.",["补齐"],"ab\nc","text"))}
impl Operation for PadLines {
    fn validate(&self) -> Result<()> {
        if self.character.chars().count() == 1 {
            Ok(())
        } else {
            Err(arg("Expected one padding character"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        pad_lines(data, max, self)
    }
}
simple_op!(
    ExtractDates,
    "extract_dates",
    info!(
        "extract",
        "Extract valid calendar dates in YYYY-MM-DD format.",
        ["日期"],
        "Date 2024-02-29",
        "text"
    ),
    1470,
    Text,
    Text,
    extract_dates
);
simple_op!(
    ExtractDomains,
    "extract_domains",
    info!(
        "extract",
        "Extract DNS names from local text.",
        ["域名"],
        "Visit https://example.org/",
        "text"
    ),
    1480,
    Text,
    Text,
    extract_domains
);
simple_op!(
    ParseObjectidTimestamp,
    "parse_objectid_timestamp",
    info!(
        "datetime",
        "Read a MongoDB ObjectId timestamp in UTC.",
        ["时间"],
        "000000000000000000000000",
        "text"
    ),
    1490,
    Text,
    Text,
    parse_objectid_timestamp
);
simple_op!(
    ParseUnixFilePermissions,
    "parse_unix_file_permissions",
    info!(
        "analysis",
        "Render an octal permission mode as symbolic permissions.",
        ["权限"],
        "0755",
        "text"
    ),
    1500,
    Text,
    Text,
    parse_unix_file_permissions
);
simple_op!(
    ParseColourCode,
    "parse_colour_code",
    info!(
        "analysis",
        "Read RGB components of a CSS hexadecimal colour.",
        ["颜色"],
        "#ff00aa",
        "text"
    ),
    1510,
    Text,
    Text,
    parse_colour_code
);
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};
fn separators(sample: &str, item: &str) -> Result<()> {
    if sample.is_empty() || item.is_empty() {
        Err(arg("Expected non-empty set delimiters"))
    } else {
        Ok(())
    }
}
fn sets(
    d: &[u8],
    m: usize,
    sample: &str,
    item: &str,
    include: impl Fn(usize, usize, usize) -> bool,
) -> Result<Vec<u8>> {
    let unescape = |s: &str| {
        s.replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\r", "\r")
    };
    let sample = unescape(sample);
    let sep = unescape(item);
    let mut members = HashMap::new();
    let mut order = vec![];
    let mut total = 0;
    for (i, group) in utf8(d)?.split(&sample).enumerate() {
        total += 1;
        for key in group.split(&sep).filter(|s| !s.is_empty()) {
            let (_, last, count) = members.entry(key).or_insert_with(|| {
                order.push(key);
                (i, usize::MAX, 0usize)
            });
            if i != *last {
                *count += 1;
                *last = i
            }

            if order.len() > 1_000_000 {
                return Err(limit("set size", 1_000_000));
            }
        }
    }
    join(
        order.into_iter().filter(|s| {
            let (first, _, count) = members[s];
            include(first, count, total)
        }),
        &sep,
        m,
    )
}
fn set_union(d: Vec<u8>, m: usize, a: &SetUnion) -> Result<Vec<u8>> {
    sets(&d, m, &a.sample_delimiter, &a.item_delimiter, |_, _, _| {
        true
    })
}
fn set_intersection(d: Vec<u8>, m: usize, a: &SetIntersection) -> Result<Vec<u8>> {
    sets(&d, m, &a.sample_delimiter, &a.item_delimiter, |_, n, t| {
        n == t
    })
}
fn set_difference(d: Vec<u8>, m: usize, a: &SetDifference) -> Result<Vec<u8>> {
    sets(&d, m, &a.sample_delimiter, &a.item_delimiter, |i, n, _| {
        i == 0 && n == 1
    })
}
fn symmetric_difference(d: Vec<u8>, m: usize, a: &SymmetricDifference) -> Result<Vec<u8>> {
    sets(&d, m, &a.sample_delimiter, &a.item_delimiter, |_, n, _| {
        n % 2 == 1
    })
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Position {
    Start,
    End,
}
fn pad_lines(d: Vec<u8>, m: usize, a: &PadLines) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for (i, line) in utf8(&d)?.split('\n').enumerate() {
        if i != 0 {
            out.push(b"\n")?
        }
        let n = a.length.saturating_sub(line.chars().count());
        check(
            m,
            out.bytes
                .len()
                .saturating_add(a.character.len().saturating_mul(n)),
        )?;
        if matches!(a.position, Position::End) {
            out.push(line.as_bytes())?
        }
        out.push(a.character.repeat(n).as_bytes())?;
        if matches!(a.position, Position::Start) {
            out.push(line.as_bytes())?
        }
    }
    Ok(out.bytes)
}
fn extract_dates(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    static DATES: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b").unwrap());
    join(
        DATES
            .find_iter(utf8(&d)?)
            .map(|v| v.as_str())
            .filter(|s| s.parse::<chrono::NaiveDate>().is_ok()),
        "\n",
        m,
    )
}
fn extract_domains(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    static DOMAINS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i-u)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b").unwrap()
    });
    join(
        DOMAINS
            .find_iter(utf8(&d)?)
            .map(|v| v.as_str())
            .filter(|s| s.len() <= 253),
        "\n",
        m,
    )
}
fn parse_objectid_timestamp(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let id = utf8(&d)?.trim();
    if id.len() != 24 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bad("Expected 24 hex digits"));
    }
    let n = u32::from_str_radix(&id[..8], 16).map_err(bad)?;
    output(
        chrono::DateTime::from_timestamp(n.into(), 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        m,
    )
}
fn parse_unix_file_permissions(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let s = utf8(&d)?.trim();
    if !(3..=4).contains(&s.len()) || !s.bytes().all(|c| matches!(c, b'0'..=b'7')) {
        return Err(bad("Expected 3 or 4 octal digits"));
    }
    let mode = u16::from_str_radix(s, 8).map_err(bad)?;
    let mut out = b"---------".to_vec();
    for (i, &c) in b"rwxrwxrwx".iter().enumerate() {
        if mode & (1 << (8 - i)) != 0 {
            out[i] = c
        }
    }
    for (idx, mask, c) in [(2, 0o4000, b's'), (5, 0o2000, b's'), (8, 0o1000, b't')] {
        if mode & mask != 0 {
            out[idx] = if out[idx] == b'x' {
                c
            } else {
                c.to_ascii_uppercase()
            }
        }
    }
    output(out, m)
}
fn parse_colour_code(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let s = utf8(&d)?.trim();
    let s = s.strip_prefix('#').unwrap_or(s);
    let full = if s.len() == 3 {
        s.chars().flat_map(|c| [c, c]).collect()
    } else {
        s.to_owned()
    };
    if full.len() != 6 {
        return Err(bad("Expected RGB or RRGGBB"));
    }
    let rgb = hex::decode(full).map_err(bad)?;
    encode_json(
        &serde_json::json!({"red":rgb[0],"green":rgb[1],"blue":rgb[2]}),
        m,
    )
}
