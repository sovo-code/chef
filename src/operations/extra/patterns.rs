use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RegularExpression {
    pattern: String,
    ignore_case: bool,
}
impl Default for RegularExpression {
    fn default() -> Self {
        Self {
            pattern: r"[0-9]+".into(),
            ignore_case: false,
        }
    }
}
inventory::submit! {Registration::new::<RegularExpression>("regular_expression",600,Text,Text).with_metadata(info!("extract","Return non-overlapping regex matches, one per line.",["正则"],"a12 b34","text"))}
impl Operation for RegularExpression {
    fn validate(&self) -> Result<()> {
        pattern(&self.pattern, self.ignore_case).map(drop)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        regular_expression(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Filter {
    pattern: String,
    ignore_case: bool,
}
impl Default for Filter {
    fn default() -> Self {
        Self {
            pattern: r"[0-9]+".into(),
            ignore_case: false,
        }
    }
}
inventory::submit! {Registration::new::<Filter>("filter",610,Text,Text).with_metadata(info!("text","Keep lines matching a regular expression.",["过滤"],"alpha\n123","text"))}
impl Operation for Filter {
    fn validate(&self) -> Result<()> {
        pattern(&self.pattern, self.ignore_case).map(drop)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        filter(data, max, self)
    }
}
simple_op!(
    Strings,
    "strings",
    info!(
        "extract",
        "Extract printable ASCII spans of at least four bytes.",
        ["字符串"],
        "hello",
        "text"
    ),
    620,
    Bytes,
    Text,
    strings
);
simple_op!(
    ExtractEmailAddresses,
    "extract_email_addresses",
    info!(
        "extract",
        "Extract email-like addresses from local text.",
        ["邮箱"],
        "Contact a@example.org",
        "text"
    ),
    630,
    Text,
    Text,
    extract_email_addresses
);
simple_op!(
    ExtractUrls,
    "extract_urls",
    info!(
        "extract",
        "Extract HTTP and HTTPS links from local text.",
        ["链接"],
        "See https://example.org/a",
        "text"
    ),
    640,
    Text,
    Text,
    extract_urls
);
simple_op!(
    ExtractIpAddresses,
    "extract_ip_addresses",
    info!(
        "extract",
        "Extract IPv4 and IPv6 literals from local text.",
        ["地址"],
        "Host 192.0.2.1",
        "text"
    ),
    650,
    Text,
    Text,
    extract_ip_addresses
);
simple_op!(
    ExtractMacAddresses,
    "extract_mac_addresses",
    info!(
        "extract",
        "Extract colon or hyphen separated MAC addresses.",
        ["网卡"],
        "id 00:11:22:33:44:55",
        "text"
    ),
    660,
    Text,
    Text,
    extract_mac_addresses
);

use regex::{Regex, RegexBuilder};
fn pattern(s: &str, ignore_case: bool) -> Result<Regex> {
    RegexBuilder::new(s)
        .case_insensitive(ignore_case)
        .size_limit(2 << 20)
        .build()
        .map_err(arg)
}
fn matches(d: &[u8], m: usize, re: &Regex) -> Result<Vec<u8>> {
    join(re.find_iter(utf8(d)?).map(|x| x.as_str()), "\n", m)
}
fn regular_expression(d: Vec<u8>, m: usize, a: &RegularExpression) -> Result<Vec<u8>> {
    matches(&d, m, &pattern(&a.pattern, a.ignore_case)?)
}
fn filter(d: Vec<u8>, m: usize, a: &Filter) -> Result<Vec<u8>> {
    let re = pattern(&a.pattern, a.ignore_case)?;
    join(utf8(&d)?.split('\n').filter(|s| re.is_match(s)), "\n", m)
}
fn strings(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    join(
        d.split(|b| !(32..=126).contains(b))
            .filter(|s| s.len() >= 4)
            .map(|s| std::str::from_utf8(s).expect("ASCII")),
        "\n",
        m,
    )
}
macro_rules! extract {
    ($name:ident,$re:literal) => {
        fn $name(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
            static RE: std::sync::LazyLock<Regex> =
                std::sync::LazyLock::new(|| Regex::new($re).unwrap());
            matches(&d, m, &RE)
        }
    };
}
extract!(
    extract_email_addresses,
    r"(?i-u)\b[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*@(?:[a-z0-9-]+\.)+[a-z]{2,}\b"
);
extract!(
    extract_mac_addresses,
    r"(?i-u)\b(?:[0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{2}(?:-[0-9a-f]{2}){5})\b"
);
fn extract_urls(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r#"(?i)\bhttps?://[^\s<>"']+"#).unwrap());
    join(
        RE.find_iter(utf8(&d)?)
            .map(|x| x.as_str().trim_end_matches(['.', ',', ';', ')'])),
        "\n",
        m,
    )
}
fn extract_ip_addresses(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    use std::net::{IpAddr, SocketAddr};
    join(
        utf8(&d)?
            .split(|c: char| !c.is_ascii_hexdigit() && !matches!(c, ':' | '.' | '[' | ']'))
            .filter_map(|s| {
                let s = s.trim_matches('.');
                s.parse::<SocketAddr>()
                    .map(|x| x.ip())
                    .or_else(|_| s.trim_matches(['[', ']']).parse::<IpAddr>())
                    .ok()
                    .map(|ip| ip.to_string())
            }),
        "\n",
        m,
    )
}
