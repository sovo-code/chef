use super::*;
simple_op!(
    ToModhex,
    "to_modhex",
    info!(
        "encoding",
        "Encode bytes using the Modhex alphabet.",
        ["编码"],
        "AB",
        "text"
    ),
    1010,
    Bytes,
    Text,
    to_modhex
);
simple_op!(
    FromModhex,
    "from_modhex",
    info!(
        "encoding",
        "Decode a Modhex string.",
        ["编码"],
        "fbfd",
        "text"
    ),
    1020,
    Text,
    Bytes,
    from_modhex
);
simple_op!(
    ToCobs,
    "to_cobs",
    info!(
        "encoding",
        "Encode a COBS block without framing.",
        ["编码"],
        "110022",
        "hex"
    ),
    1030,
    Bytes,
    Bytes,
    to_cobs
);
simple_op!(
    FromCobs,
    "from_cobs",
    info!(
        "encoding",
        "Decode an unframed COBS block.",
        ["编码"],
        "02110222",
        "hex"
    ),
    1040,
    Bytes,
    Bytes,
    from_cobs
);
simple_op!(
    ToBcd,
    "to_bcd",
    info!(
        "encoding",
        "Pack decimal digits into BCD bytes.",
        ["编码"],
        "1234",
        "text"
    ),
    1050,
    Text,
    Bytes,
    to_bcd
);
simple_op!(
    FromBcd,
    "from_bcd",
    info!(
        "encoding",
        "Unpack BCD bytes into decimal digits.",
        ["编码"],
        "1234",
        "hex"
    ),
    1060,
    Bytes,
    Text,
    from_bcd
);
simple_op!(
    ToBase58,
    "to_base58",
    info!(
        "encoding",
        "Encode bytes using the Bitcoin alphabet.",
        ["编码"],
        "Hello World",
        "text"
    ),
    1070,
    Bytes,
    Text,
    to_base58
);
simple_op!(
    FromBase58,
    "from_base58",
    info!(
        "encoding",
        "Decode a Bitcoin alphabet string.",
        ["编码"],
        "JxF12TrwUP45BMd",
        "text"
    ),
    1080,
    Text,
    Bytes,
    from_base58
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Split {
    delimiter: String,
    separator: String,
}
impl Default for Split {
    fn default() -> Self {
        Self {
            delimiter: ",".into(),
            separator: "\\n".into(),
        }
    }
}
inventory::submit! {Registration::new::<Split>("split",1090,Text,Text).with_metadata(info!("text","Replace a delimiter with a new separator.",["文本"],"a,b","text"))}
impl Operation for Split {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        split(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Wrap {
    #[schemars(range(min = 1))]
    width: usize,
}
impl Default for Wrap {
    fn default() -> Self {
        Self { width: 80 }
    }
}
inventory::submit! {Registration::new::<Wrap>("wrap",1100,Text,Text).with_metadata(info!("text","Wrap lines by Unicode scalar count.",["文本"],"abc","text"))}
impl Operation for Wrap {
    fn validate(&self) -> Result<()> {
        if self.width > 0 {
            Ok(())
        } else {
            Err(arg("Zero width"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        wrap(data, max, self)
    }
}
simple_op!(
    RemoveAnsiEscapeCodes,
    "remove_ansi_escape_codes",
    info!(
        "text",
        "Strip ANSI control sequences.",
        ["文本"],
        "\x1b[31mred\x1b[0m",
        "text"
    ),
    1110,
    Text,
    Text,
    remove_ansi_escape_codes
);
simple_op!(
    ToSnakeCase,
    "to_snake_case",
    info!(
        "text",
        "Join words with underscores.",
        ["文本"],
        "Hello World",
        "text"
    ),
    1120,
    Text,
    Text,
    to_snake_case
);
simple_op!(
    ToCamelCase,
    "to_camel_case",
    info!(
        "text",
        "Join words in lower camel case.",
        ["文本"],
        "Hello World",
        "text"
    ),
    1130,
    Text,
    Text,
    to_camel_case
);
simple_op!(
    ToKebabCase,
    "to_kebab_case",
    info!(
        "text",
        "Join words with hyphens.",
        ["文本"],
        "Hello World",
        "text"
    ),
    1140,
    Text,
    Text,
    to_kebab_case
);
simple_op!(
    AlternatingCaps,
    "alternating_caps",
    info!("text", "Alternate letter case.", ["文本"], "hello", "text"),
    1150,
    Text,
    Text,
    alternating_caps
);

const MODHEX: &[u8] = b"cbdefghijklnrtuv";
fn to_modhex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    check(m, d.len().saturating_mul(2))?;
    Ok(d.into_iter()
        .flat_map(|b| [MODHEX[(b >> 4) as usize], MODHEX[(b & 15) as usize]])
        .collect())
}
fn from_modhex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if !d.len().is_multiple_of(2) {
        return Err(bad("Incomplete Modhex pair"));
    }
    check(m, d.len() / 2)?;
    let digit = |b: u8| {
        MODHEX
            .iter()
            .position(|&v| v == b.to_ascii_lowercase())
            .map(|n| n as u8)
            .ok_or_else(|| bad("Invalid Modhex"))
    };
    d.as_chunks::<2>()
        .0
        .iter()
        .map(|p| Ok(digit(p[0])? << 4 | digit(p[1])?))
        .collect()
}
fn to_cobs(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut b = Buffer::new(m);
    for block in d.split(|&v| v == 0) {
        for chunk in block.chunks(254) {
            b.push(&[chunk.len() as u8 + 1])?;
            b.push(chunk)?
        }
        if block.len().is_multiple_of(254) {
            b.push(&[1])?
        }
    }
    Ok(b.bytes)
}
fn from_cobs(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if d.is_empty() || d.contains(&0) {
        return Err(bad("Invalid COBS block"));
    }
    let mut b = Buffer::new(m);
    let mut s = d.as_slice();
    while !s.is_empty() {
        let n = s[0] as usize;
        if n > s.len() {
            return Err(bad("Truncated COBS"));
        }
        b.push(&s[1..n])?;
        s = &s[n..];
        if n < 255 && !s.is_empty() {
            b.push(&[0])?
        }
    }
    Ok(b.bytes)
}
fn to_bcd(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if !d.iter().all(u8::is_ascii_digit) {
        return Err(bad("Expected decimal digits"));
    }
    let mut out = Buffer::new(m);
    if d.len() % 2 == 1 {
        out.push(&[d[0] - 48])?
    }
    for p in d[d.len() % 2..].as_chunks::<2>().0 {
        out.push(&[(p[0] - 48) << 4 | (p[1] - 48)])?
    }
    Ok(out.bytes)
}
fn from_bcd(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if d.iter().any(|b| b >> 4 > 9 || b & 15 > 9) {
        return Err(bad("Invalid BCD digit"));
    }
    check(m, d.len().saturating_mul(2))?;
    Ok(hex::encode(d).into_bytes())
}
fn to_base58(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if d.len() > 16384 {
        return Err(limit("Base58 bytes", 16384));
    }
    output(bs58::encode(d).into_string(), m)
}
fn from_base58(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if d.len() > 22500 {
        return Err(limit("Base58 characters", 22500));
    }
    output(bs58::decode(d).into_vec().map_err(bad)?, m)
}
fn sep(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\r", "\r")
}
fn split(d: Vec<u8>, m: usize, a: &Split) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    let sep_out = sep(&a.separator);
    if a.delimiter.is_empty() {
        return join(s.chars().map(|c| c.to_string()), &sep_out, m);
    }
    join(s.split(&sep(&a.delimiter)), &sep_out, m)
}
fn wrap(d: Vec<u8>, m: usize, a: &Wrap) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut col = 0;
    for c in utf8(&d)?.chars() {
        if c == '\n' {
            col = 0
        } else {
            if col == a.width {
                out.push(b"\n")?;
                col = 0
            }
            col += 1
        }
        out.push(c.encode_utf8(&mut [0; 4]).as_bytes())?
    }
    Ok(out.bytes)
}
fn remove_ansi_escape_codes(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
            .unwrap()
    });
    output(RE.replace_all(utf8(&d)?, "").into_owned(), m)
}
fn words(d: &[u8], m: usize, separator: &str) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut previous = None;
    for c in utf8(d)?.chars() {
        if !c.is_alphanumeric() {
            previous = None;
            continue;
        }
        let boundary = !out.bytes.is_empty()
            && (previous.is_none() || previous == Some(true) && c.is_uppercase());
        if boundary {
            out.push(separator.as_bytes())?
        }
        if boundary && separator.is_empty() {
            write!(out, "{}", c.to_uppercase())
        } else {
            write!(out, "{}", c.to_lowercase())
        }
        .map_err(|_| limit("output", m))?;
        previous = Some(c.is_lowercase())
    }
    Ok(out.bytes)
}
fn to_snake_case(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    words(&d, m, "_")
}
fn to_kebab_case(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    words(&d, m, "-")
}
fn to_camel_case(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    words(&d, m, "")
}
fn alternating_caps(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut upper = true;
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        if upper {
            write!(out, "{}", c.to_uppercase())
        } else {
            write!(out, "{}", c.to_lowercase())
        }
        .map_err(|_| limit("output", m))?;
        if c.is_alphabetic() {
            upper = !upper
        }
    }
    Ok(out.bytes)
}
