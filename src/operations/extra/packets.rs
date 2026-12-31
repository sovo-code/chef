use super::*;
simple_op!(
    StripHttpHeaders,
    "strip_http_headers",
    info!(
        "network",
        "Remove the first HTTP header block.",
        ["报文"],
        "HTTP/1.1 200 OK\r\nX: y\r\n\r\nHi",
        "text"
    ),
    2290,
    Bytes,
    Bytes,
    strip_http_headers
);
simple_op!(
    DechunkHttpResponse,
    "dechunk_http_response",
    info!(
        "network",
        "Decode a chunked HTTP body.",
        ["报文"],
        "2\r\nHi\r\n0\r\n\r\n",
        "text"
    ),
    2300,
    Bytes,
    Bytes,
    dechunk_http_response
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseIpv4Header {
    input_format: InputFormat,
    output_format: IpFormat,
}
impl Default for ParseIpv4Header {
    fn default() -> Self {
        Self {
            input_format: InputFormat::Hex,
            output_format: IpFormat::Table,
        }
    }
}
inventory::submit! {Registration::new::<ParseIpv4Header>("parse_ipv4_header",2310,Bytes,Text).with_metadata(info!("network","Read a local IPv4 packet header.",["报文"],"450000160000000040110000c0000201c63364024869","text"))}
impl Operation for ParseIpv4Header {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_ipv4_header(data, max, self)
    }
}
simple_op!(
    StripIpv4Header,
    "strip_ipv4_header",
    info!(
        "network",
        "Return the IPv4 payload.",
        ["报文"],
        "450000160000000040110000c0000201c63364024869",
        "hex"
    ),
    2320,
    Bytes,
    Bytes,
    strip_ipv4_header
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseUdp {
    input_format: InputFormat,
}
impl Default for ParseUdp {
    fn default() -> Self {
        Self {
            input_format: InputFormat::Hex,
        }
    }
}
inventory::submit! {Registration::new::<ParseUdp>("parse_udp",2330,Bytes,Text).with_metadata(info!("network","Read a local UDP datagram.",["报文"],"00351234000a00004869","text"))}
impl Operation for ParseUdp {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_udp(data, max, self)
    }
}
simple_op!(
    StripUdpHeader,
    "strip_udp_header",
    info!(
        "network",
        "Return UDP data excluding the header.",
        ["报文"],
        "00351234000a00004869",
        "hex"
    ),
    2340,
    Bytes,
    Bytes,
    strip_udp_header
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseTcp {
    input_format: InputFormat,
}
impl Default for ParseTcp {
    fn default() -> Self {
        Self {
            input_format: InputFormat::Hex,
        }
    }
}
inventory::submit! {Registration::new::<ParseTcp>("parse_tcp",2350,Bytes,Text).with_metadata(info!("network","Read a local TCP segment.",["报文"],"00351234000000010000000250100010000000004869","text"))}
impl Operation for ParseTcp {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_tcp(data, max, self)
    }
}
simple_op!(
    StripTcpHeader,
    "strip_tcp_header",
    info!(
        "network",
        "Return TCP data excluding options and header.",
        ["报文"],
        "00351234000000010000000250100010000000004869",
        "hex"
    ),
    2360,
    Bytes,
    Bytes,
    strip_tcp_header
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseEthernetFrame {
    input_type: EtherInput,
    return_type: EtherOutput,
}
impl Default for ParseEthernetFrame {
    fn default() -> Self {
        Self {
            input_type: EtherInput::Raw,
            return_type: EtherOutput::Text,
        }
    }
}
inventory::submit! {Registration::new::<ParseEthernetFrame>("parse_ethernet_frame",2370,Bytes,Text).with_metadata(info!("network","Read Ethernet II frame fields.",["报文"],"00112233445566778899aabb08004869","hex"))}
impl Operation for ParseEthernetFrame {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_ethernet_frame(data, max, self)
    }
}
simple_op!(
    ParseTlsRecord,
    "parse_tls_record",
    info!(
        "network",
        "Read TLS record framing without decrypting.",
        ["报文"],
        "17030300024869",
        "hex"
    ),
    2380,
    Bytes,
    Text,
    parse_tls_record
);
simple_op!(
    ParseIpv6Address,
    "parse_ipv6_address",
    info!(
        "network",
        "Normalize IPv6 address notation.",
        ["报文"],
        "2001:db8::1",
        "text"
    ),
    2390,
    Text,
    Text,
    parse_ipv6_address
);
simple_op!(
    ParseUri,
    "parse_uri",
    info!(
        "network",
        "Split an absolute URI into named components.",
        ["报文"],
        "https://example.org/a?q=1#x",
        "text"
    ),
    2400,
    Text,
    Text,
    parse_uri
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FormatMacAddresses {
    case: MacCase,
    compact: bool,
    dash: bool,
    colon: bool,
    cisco: bool,
    interface_id: bool,
}
impl Default for FormatMacAddresses {
    fn default() -> Self {
        Self {
            case: MacCase::Both,
            compact: true,
            dash: true,
            colon: true,
            cisco: false,
            interface_id: false,
        }
    }
}
inventory::submit! {Registration::new::<FormatMacAddresses>("format_mac_addresses",2410,Text,Text).with_metadata(info!("network","Format a 48-bit MAC address.",["报文"],"aabbccddeeff","text"))}
impl Operation for FormatMacAddresses {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        format_mac_addresses(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct GroupIpAddresses {
    delimiter: IpDelimiter,
    #[schemars(range(max = 32))]
    subnet: u8,
    subnets_only: bool,
}
impl Default for GroupIpAddresses {
    fn default() -> Self {
        Self {
            delimiter: IpDelimiter::Line,
            subnet: 24,
            subnets_only: false,
        }
    }
}
inventory::submit! {Registration::new::<GroupIpAddresses>("group_ip_addresses",2420,Text,Text).with_metadata(info!("network","Group local IPv4 addresses into CIDR blocks.",["报文"],"192.0.2.1\n192.0.2.3","text"))}
impl Operation for GroupIpAddresses {
    fn validate(&self) -> Result<()> {
        if self.subnet <= 32 {
            Ok(())
        } else {
            Err(arg("Expected CIDR prefix 0..32"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        group_ip_addresses(data, max, self)
    }
}

use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr};

fn strip_http_headers(mut d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if let Some(index) = d.windows(4).position(|s| s == b"\r\n\r\n") {
        d.drain(..index + 4);
    } else if let Some(index) = d.windows(2).position(|s| s == b"\n\n") {
        d.drain(..index + 2);
    }
    output(d, m)
}
fn dechunk_http_response(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fn line<'a>(s: &mut &'a [u8]) -> Result<&'a [u8]> {
        let i = s
            .windows(2)
            .position(|p| p == b"\r\n")
            .ok_or_else(|| bad("Expected CRLF"))?;
        let part = &s[..i];
        *s = &s[i + 2..];
        Ok(part)
    }
    let mut s = d.as_slice();
    let mut out = Buffer::new(m);
    loop {
        let token = line(&mut s)?.split(|&c| c == b';').next().unwrap();
        if token.is_empty() || !token.iter().all(u8::is_ascii_hexdigit) {
            return Err(bad("Invalid chunk length"));
        }
        let len = usize::from_str_radix(utf8(token)?, 16).map_err(bad)?;
        if len == 0 {
            while !line(&mut s)?.is_empty() {}
            if !s.is_empty() {
                return Err(bad("Trailing chunk data"));
            }
            return Ok(out.bytes);
        }
        out.push(s.get(..len).ok_or_else(|| bad("Truncated chunk"))?)?;
        s = s[len..]
            .strip_prefix(b"\r\n")
            .ok_or_else(|| bad("Missing chunk terminator"))?;
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum InputFormat {
    Hex,
    Raw,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum IpFormat {
    Table,
    #[serde(rename = "Data (hex)")]
    Hex,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum EtherInput {
    Raw,
    Hex,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum EtherOutput {
    #[serde(rename = "Text output")]
    Text,
    #[serde(rename = "Packet data (hex)")]
    Hex,
}
fn input(d: Vec<u8>, is_hex: bool) -> Result<Vec<u8>> {
    if is_hex {
        hex::decode(utf8(&d)?.split_whitespace().collect::<String>()).map_err(bad)
    } else {
        Ok(d)
    }
}
fn u16_at(d: &[u8], i: usize) -> usize {
    u16::from_be_bytes([d[i], d[i + 1]]) as usize
}
fn ipv4(d: &[u8]) -> Result<&[u8]> {
    if d.len() < 20 || d[0] >> 4 != 4 {
        return Err(bad("Invalid IPv4 header"));
    }
    let start = usize::from(d[0] & 15) * 4;
    if start < 20 {
        return Err(bad("Invalid IPv4 header length"));
    }
    d.get(start..u16_at(d, 2))
        .ok_or_else(|| bad("Invalid IPv4 total length"))
}
fn parse_ipv4_header(d: Vec<u8>, m: usize, a: &ParseIpv4Header) -> Result<Vec<u8>> {
    let d = input(d, matches!(a.input_format, InputFormat::Hex))?;
    let body = ipv4(&d)?;
    let payload = hex_body(body, m)?;
    if matches!(a.output_format, IpFormat::Hex) {
        return output(payload, m);
    }
    let addr = |i: usize| Ipv4Addr::new(d[i], d[i + 1], d[i + 2], d[i + 3]);
    encode_json(
        &json!({"source":addr(12),"destination":addr(16),"protocol":d[9],"ttl":d[8],"header_bytes":(d[0]&15)*4,"total_bytes":u16_at(&d,2),"payload":payload}),
        m,
    )
}
fn hex_body(d: &[u8], m: usize) -> Result<String> {
    check(m, d.len().saturating_mul(2))?;
    Ok(hex::encode(d))
}
fn strip_ipv4_header(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(ipv4(&d)?, m)
}
fn udp(d: &[u8]) -> Result<&[u8]> {
    if d.len() < 8 {
        return Err(bad("Truncated UDP header"));
    }
    d.get(8..u16_at(d, 4))
        .ok_or_else(|| bad("Invalid UDP length"))
}
fn parse_udp(d: Vec<u8>, m: usize, a: &ParseUdp) -> Result<Vec<u8>> {
    let d = input(d, matches!(a.input_format, InputFormat::Hex))?;
    let payload = hex_body(udp(&d)?, m)?;
    encode_json(
        &json!({"source_port":u16_at(&d,0),"destination_port":u16_at(&d,2),"length":u16_at(&d,4),"checksum":hex::encode(&d[6..8]),"payload":payload}),
        m,
    )
}
fn strip_udp_header(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(udp(&d)?, m)
}
fn tcp(d: &[u8]) -> Result<&[u8]> {
    if d.len() < 20 || d[12] >> 4 < 5 {
        return Err(bad("Invalid TCP header"));
    }
    d.get(usize::from(d[12] >> 4) * 4..)
        .ok_or_else(|| bad("Truncated TCP options"))
}
fn parse_tcp(d: Vec<u8>, m: usize, a: &ParseTcp) -> Result<Vec<u8>> {
    let d = input(d, matches!(a.input_format, InputFormat::Hex))?;
    let body = tcp(&d)?;
    let number = |i: usize| u32::from_be_bytes(d[i..i + 4].try_into().unwrap());
    encode_json(
        &json!({"source_port":u16_at(&d,0),"destination_port":u16_at(&d,2),"sequence":number(4),"acknowledgement":number(8),"header_bytes":d.len()-body.len(),"flags":d[13],"window":u16_at(&d,14),"payload":hex_body(body,m)?}),
        m,
    )
}
fn strip_tcp_header(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(tcp(&d)?, m)
}
fn mac(d: &[u8], sep: &str) -> String {
    d.iter()
        .map(|v| format!("{v:02x}"))
        .collect::<Vec<_>>()
        .join(sep)
}
fn parse_ethernet_frame(d: Vec<u8>, m: usize, a: &ParseEthernetFrame) -> Result<Vec<u8>> {
    let d = input(d, matches!(a.input_type, EtherInput::Hex))?;
    if d.len() < 14 {
        return Err(bad("Truncated Ethernet frame"));
    }
    let payload = hex_body(&d[14..], m)?;
    if matches!(a.return_type, EtherOutput::Hex) {
        return output(payload, m);
    }
    encode_json(
        &json!({"source":mac(&d[6..12],":"),"destination":mac(&d[..6],":"),"ether_type":hex::encode(&d[12..14]),"payload":payload}),
        m,
    )
}
fn parse_tls_record(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    out.push(b"[")?;
    let mut s = d.as_slice();
    while !s.is_empty() {
        if s.len() < 5 || s[1] != 3 || !(20..=24).contains(&s[0]) {
            return Err(bad("Invalid TLS record header"));
        }
        let n = u16_at(s, 3);
        let body = s.get(5..5 + n).ok_or_else(|| bad("Truncated TLS record"))?;
        if out.bytes.len() > 1 {
            out.push(b",")?
        }
        out.json(&json!({"type":s[0],"version":hex::encode(&s[1..3]),"length":n,"fragment":hex_body(body,m)?}))?;
        s = &s[5 + n..]
    }
    out.push(b"]")?;
    Ok(out.bytes)
}
fn parse_ipv6_address(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let ip = utf8(&d)?.trim().parse::<Ipv6Addr>().map_err(bad)?;
    let expanded = ip.segments().map(|s| format!("{s:04x}")).join(":");
    encode_json(&json!({"compressed":ip,"expanded":expanded}), m)
}
fn parse_uri(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let u = url::Url::parse(utf8(&d)?.trim()).map_err(bad)?;
    encode_json(
        &json!({"scheme":u.scheme(),"host":u.host_str(),"port":u.port(),"path":u.path(),"query":u.query(),"fragment":u.fragment()}),
        m,
    )
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum MacCase {
    Both,
    #[serde(rename = "Upper only")]
    Upper,
    #[serde(rename = "Lower only")]
    Lower,
}
fn format_mac_addresses(d: Vec<u8>, m: usize, a: &FormatMacAddresses) -> Result<Vec<u8>> {
    let mut rows = vec![];
    for line in utf8(&d)?.lines() {
        let raw = line.trim().replace([':', '-', '.'], "");
        if raw.len() != 12 {
            return Err(bad("Expected a 48-bit MAC address"));
        }
        let b = hex::decode(&raw).map_err(bad)?;
        let mut forms = vec![];
        if a.compact {
            forms.push(hex::encode(&b))
        }
        if a.dash {
            forms.push(mac(&b, "-"))
        }
        if a.colon {
            forms.push(mac(&b, ":"))
        }
        if a.cisco {
            forms.push(b.chunks(2).map(hex::encode).collect::<Vec<_>>().join("."))
        }
        if a.interface_id {
            forms.push(
                [b[0] ^ 2, b[1], b[2], 255, 254, b[3], b[4], b[5]]
                    .chunks(2)
                    .map(hex::encode)
                    .collect::<Vec<_>>()
                    .join(":"),
            )
        }
        if !matches!(a.case, MacCase::Lower) {
            rows.extend(forms.iter().map(|x| x.to_ascii_uppercase()))
        }
        if !matches!(a.case, MacCase::Upper) {
            rows.extend(forms)
        }
        if rows.len() > 100000 {
            return Err(limit("MAC rows", 100000));
        }
    }
    join(rows, "\n", m)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum IpDelimiter {
    Line,
    Comma,
    Space,
    Semicolon,
}
fn group_ip_addresses(d: Vec<u8>, m: usize, a: &GroupIpAddresses) -> Result<Vec<u8>> {
    let sep = match a.delimiter {
        IpDelimiter::Line => '\n',
        IpDelimiter::Space => ' ',
        IpDelimiter::Comma => ',',
        IpDelimiter::Semicolon => ';',
    };
    let mask = u32::MAX.checked_shl(32 - u32::from(a.subnet)).unwrap_or(0);
    let mut groups = std::collections::BTreeMap::new();
    for (i, part) in utf8(&d)?
        .split(sep)
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .enumerate()
    {
        if i == 100000 {
            return Err(limit("addresses", 100000));
        }
        let ip = part.parse::<Ipv4Addr>().map_err(bad)?;
        let key = format!("{}/{}", Ipv4Addr::from(u32::from(ip) & mask), a.subnet);
        groups.entry(key).or_insert_with(Vec::new).push(ip);
    }
    if a.subnets_only {
        join(groups.keys(), "\n", m)
    } else {
        encode_json(&groups, m)
    }
}
