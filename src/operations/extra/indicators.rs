use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ChangeIpFormat {
    input_format: Ip,
    output_format: Ip,
}
impl Default for ChangeIpFormat {
    fn default() -> Self {
        Self {
            input_format: Ip::Dotted,
            output_format: Ip::Dotted,
        }
    }
}
inventory::submit! {Registration::new::<ChangeIpFormat>("change_ip_format",2630,Text,Text).with_metadata(info!("network","Convert IPv4 representations.",["地址"],"192.0.2.1","text"))}
impl Operation for ChangeIpFormat {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        change_ip_format(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DefangUrl {
    escape_dots: bool,
    escape_http: bool,
    escape_scheme: bool,
    process: Scope,
}
impl Default for DefangUrl {
    fn default() -> Self {
        Self {
            escape_dots: true,
            escape_http: true,
            escape_scheme: true,
            process: Scope::Domains,
        }
    }
}
inventory::submit! {Registration::new::<DefangUrl>("defang_url",2640,Text,Text).with_metadata(info!("text","Defang links and domains.",["文本"],"https://example.org","text"))}
impl Operation for DefangUrl {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        defang_url(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FangUrl {
    restore_dots: bool,
    restore_http: bool,
    restore_scheme: bool,
}
impl Default for FangUrl {
    fn default() -> Self {
        Self {
            restore_dots: true,
            restore_http: true,
            restore_scheme: true,
        }
    }
}
inventory::submit! {Registration::new::<FangUrl>("fang_url",2650,Text,Text).with_metadata(info!("text","Restore defanged links.",["文本"],"hxxps[://]example[.]org","text"))}
impl Operation for FangUrl {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        fang_url(data, max, self)
    }
}
simple_op!(
    DefangIpAddresses,
    "defang_ip_addresses",
    info!(
        "text",
        "Defang IPv4 and IPv6 addresses.",
        ["文本"],
        "192.0.2.1",
        "text"
    ),
    2660,
    Text,
    Text,
    defang_ip_addresses
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ExtractHashes {
    #[schemars(range(min = 0, max = 4096))]
    length: usize,
    all_hashes: bool,
    display_total: bool,
}
impl Default for ExtractHashes {
    fn default() -> Self {
        Self {
            length: 40,
            all_hashes: false,
            display_total: false,
        }
    }
}
inventory::submit! {Registration::new::<ExtractHashes>("extract_hashes",2670,Text,Text).with_metadata(info!("extract","Extract hexadecimal hash strings.",["提取"],"a aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","text"))}
impl Operation for ExtractHashes {
    fn validate(&self) -> Result<()> {
        if self.length > 4096 {
            return Err(arg("length must be 0..4096"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        extract_hashes(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Murmurhash3 {
    seed: u32,
    signed: bool,
}
inventory::submit! {Registration::new::<Murmurhash3>("murmurhash3",2680,Text,Text).with_metadata(info!("analysis","Compute MurmurHash3 x86 32-bit.",["散列"],"Hello World!","text"))}
impl Operation for Murmurhash3 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        murmurhash3(data, max, self)
    }
}

use regex::Regex;
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
};
#[derive(Serialize, Deserialize, JsonSchema)]
enum Ip {
    #[serde(rename = "Dotted Decimal")]
    Dotted,
    Decimal,
    Octal,
    Hex,
}
fn change_ip_format(d: Vec<u8>, m: usize, a: &ChangeIpFormat) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for line in utf8(&d)?.lines().filter(|l| !l.is_empty()) {
        let v = match a.input_format {
            Ip::Dotted => u32::from(line.parse::<Ipv4Addr>().map_err(bad)?),
            Ip::Decimal => line.parse().map_err(bad)?,
            Ip::Octal => u32::from_str_radix(line, 8).map_err(bad)?,
            Ip::Hex => u32::from_str_radix(&line.trim_start_matches("0x").replace(' ', ""), 16)
                .map_err(bad)?,
        };
        let value = match a.output_format {
            Ip::Dotted => Ipv4Addr::from(v).to_string(),
            Ip::Decimal => v.to_string(),
            Ip::Octal => format!("0{v:o}"),
            Ip::Hex => format!("{v:08x}"),
        };
        if !out.bytes.is_empty() {
            out.push(b"\n")?
        }
        out.push(value.as_bytes())?
    }
    Ok(out.bytes)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Scope {
    #[serde(rename = "Valid domains and full URLs")]
    Domains,
    #[serde(rename = "Only full URLs")]
    Urls,
    Everything,
}
fn transform(s: &str, re: &Regex, m: usize, f: impl Fn(&str) -> String) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut start = 0;
    for mat in re.find_iter(s) {
        out.push(&s.as_bytes()[start..mat.start()])?;
        out.push(f(mat.as_str()).as_bytes())?;
        start = mat.end()
    }
    out.push(&s.as_bytes()[start..])?;
    Ok(out.bytes)
}
fn defang_url(d: Vec<u8>, m: usize, a: &DefangUrl) -> Result<Vec<u8>> {
    static URL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"']+"#).unwrap());
    static BOTH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)\b(?:[a-z][a-z0-9+.-]*://[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,}\b)"#)
            .unwrap()
    });
    static HTTP: LazyLock<Regex> = LazyLock::new(|| Regex::new("(?i)http").unwrap());
    let apply = |s: &str| {
        let mut v = s.to_string();
        if a.escape_dots {
            v = v.replace('.', "[.]")
        }
        if a.escape_http {
            v = HTTP.replace_all(&v, "hxxp").into_owned()
        }
        if a.escape_scheme {
            v = v.replace("://", "[://]")
        }
        v
    };
    let s = utf8(&d)?;
    match a.process {
        Scope::Everything => output(apply(s), m),
        Scope::Domains => transform(s, &BOTH, m, apply),
        Scope::Urls => transform(s, &URL, m, apply),
    }
}
fn fang_url(d: Vec<u8>, m: usize, a: &FangUrl) -> Result<Vec<u8>> {
    let mut v = String::from_utf8(d).map_err(bad)?;
    if a.restore_dots {
        v = v.replace("[.]", ".")
    }
    if a.restore_http {
        v = v.replace("hxxp", "http")
    }
    if a.restore_scheme {
        v = v.replace("[://]", "://")
    }
    output(v, m)
}
fn defang_ip_addresses(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    static IP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|[a-fA-F0-9:]*:[a-fA-F0-9:]+").unwrap()
    });
    transform(utf8(&d)?, &IP, m, |s| {
        if s.parse::<Ipv4Addr>().is_ok() {
            s.replace('.', "[.]")
        } else if s.parse::<Ipv6Addr>().is_ok() {
            s.replace(':', "[:]")
        } else {
            s.into()
        }
    })
}
fn extract_hashes(d: Vec<u8>, m: usize, a: &ExtractHashes) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut count = 0;
    let sizes: &[usize] = if a.all_hashes {
        &[1, 2, 4, 8, 16, 32, 40, 48, 56, 64, 80, 96, 128, 256]
    } else {
        std::slice::from_ref(&a.length)
    };
    let s = utf8(&d)?;
    for &n in sizes {
        if n == 0 {
            continue;
        }
        let re = Regex::new(&format!(r"(?i-u)\b[a-f0-9]{{{n}}}\b")).map_err(arg)?;
        for mat in re.find_iter(s) {
            if count > 0 {
                out.push(b"\n")?
            }
            out.push(mat.as_str().as_bytes())?;
            count += 1;
        }
    }
    if a.display_total {
        let mut result = Buffer::new(m);
        result.push(format!("Total Results: {count}\n\n").as_bytes())?;
        result.push(&out.bytes)?;
        return Ok(result.bytes);
    }
    Ok(out.bytes)
}
fn murmurhash3(d: Vec<u8>, m: usize, a: &Murmurhash3) -> Result<Vec<u8>> {
    fn mix(x: u32) -> u32 {
        x.wrapping_mul(0xcc9e2d51)
            .rotate_left(15)
            .wrapping_mul(0x1b873593)
    }
    let mut h = a.seed;
    let mut size = 0u32;
    let mut block = 0;
    for unit in utf8(&d)?.encode_utf16() {
        block |= u32::from(unit & 255) << (8 * (size % 4));
        size += 1;
        if size.is_multiple_of(4) {
            h = (h ^ mix(block))
                .rotate_left(13)
                .wrapping_mul(5)
                .wrapping_add(0xe6546b64);
            block = 0
        }
    }
    h ^= mix(block) ^ size;
    h = (h ^ (h >> 16)).wrapping_mul(0x85ebca6b);
    h = (h ^ (h >> 13)).wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    output(
        if a.signed {
            (h as i32).to_string()
        } else {
            h.to_string()
        },
        m,
    )
}
