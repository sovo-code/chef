use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBinary {
    delimiter: Sep,
    #[schemars(range(min = 1, max = 8))]
    bits: usize,
}
impl Default for ToBinary {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
            bits: 8,
        }
    }
}
inventory::submit! {Registration::new::<ToBinary>("to_binary",270,Bytes,Text).with_metadata(info!("numbers","Render each byte as eight binary digits.",["二进制"],"A","text"))}
impl Operation for ToBinary {
    fn validate(&self) -> Result<()> {
        if (1..=8).contains(&self.bits) {
            Ok(())
        } else {
            Err(arg("Expected 1..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_binary(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBinary {
    delimiter: Sep,
    #[schemars(range(min = 1, max = 8))]
    bits: usize,
}
impl Default for FromBinary {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
            bits: 8,
        }
    }
}
inventory::submit! {Registration::new::<FromBinary>("from_binary",280,Text,Bytes).with_metadata(info!("numbers","Parse groups of eight binary digits.",["二进制"],"01000001","text"))}
impl Operation for FromBinary {
    fn validate(&self) -> Result<()> {
        if (1..=8).contains(&self.bits) {
            Ok(())
        } else {
            Err(arg("Expected 1..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_binary(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToOctal {
    delimiter: Sep,
}
impl Default for ToOctal {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<ToOctal>("to_octal",290,Bytes,Text).with_metadata(info!("numbers","Render bytes as three-digit octal values.",["八进制"],"A","text"))}
impl Operation for ToOctal {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_octal(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromOctal {
    delimiter: Sep,
}
impl Default for FromOctal {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<FromOctal>("from_octal",300,Text,Bytes).with_metadata(info!("numbers","Parse whitespace separated octal bytes.",["八进制"],"101","text"))}
impl Operation for FromOctal {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_octal(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToDecimal {
    delimiter: Sep,
}
impl Default for ToDecimal {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<ToDecimal>("to_decimal",310,Bytes,Text).with_metadata(info!("numbers","Write byte values as decimal numbers.",["十进制"],"AB","text"))}
impl Operation for ToDecimal {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_decimal(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromDecimal {
    delimiter: Sep,
}
impl Default for FromDecimal {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<FromDecimal>("from_decimal",320,Text,Bytes).with_metadata(info!("numbers","Read decimal byte values separated by whitespace.",["十进制"],"65 66","text"))}
impl Operation for FromDecimal {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_decimal(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema, Clone, Copy)]
enum Sep {
    Space,
    Comma,
    Colon,
    Semicolon,
    Line,
    Tab,
    Null,
}
impl Sep {
    fn separator(self) -> &'static str {
        match self {
            Self::Space => " ",
            Self::Comma => ",",
            Self::Colon => ":",
            Self::Semicolon => ";",
            Self::Line => "\n",
            Self::Tab => "\t",
            Self::Null => "\0",
        }
    }
    fn tokens(self, d: &[u8]) -> Result<impl Iterator<Item = &str>> {
        let ch = self.separator().chars().next().unwrap();
        Ok(utf8(d)?
            .split(move |c: char| c == ch || c.is_ascii_whitespace())
            .filter(|s| !s.is_empty()))
    }
}
simple_op!(
    ToCharcode,
    "to_charcode",
    info!(
        "numbers",
        "Show Unicode scalar values in hexadecimal.",
        ["码点"],
        "A你",
        "text"
    ),
    330,
    Text,
    Text,
    to_charcode
);
simple_op!(
    FromCharcode,
    "from_charcode",
    info!(
        "numbers",
        "Decode hexadecimal Unicode scalar values.",
        ["码点"],
        "41 4f60",
        "text"
    ),
    340,
    Text,
    Text,
    from_charcode
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBase {
    #[schemars(range(min = 2, max = 36))]
    radix: u8,
}
impl Default for ToBase {
    fn default() -> Self {
        Self { radix: 16 }
    }
}
inventory::submit! {Registration::new::<ToBase>("to_base",350,Text,Text).with_metadata(info!("numbers","Convert a signed decimal integer to radix 2 through 36.",["进制"],"255","text"))}
impl Operation for ToBase {
    fn validate(&self) -> Result<()> {
        radix(self.radix)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_base(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBase {
    #[schemars(range(min = 2, max = 36))]
    radix: u8,
}
impl Default for FromBase {
    fn default() -> Self {
        Self { radix: 16 }
    }
}
inventory::submit! {Registration::new::<FromBase>("from_base",360,Text,Text).with_metadata(info!("numbers","Convert a signed integer from radix 2 through 36.",["进制"],"ff","text"))}
impl Operation for FromBase {
    fn validate(&self) -> Result<()> {
        radix(self.radix)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_base(data, max, self)
    }
}
simple_op!(
    ToHtmlEntity,
    "to_html_entity",
    info!(
        "encoding",
        "Escape HTML markup and quotes.",
        ["实体"],
        "<a&b>",
        "text"
    ),
    370,
    Text,
    Text,
    to_html_entity
);
simple_op!(
    FromHtmlEntity,
    "from_html_entity",
    info!(
        "encoding",
        "Decode named and numeric HTML entities.",
        ["实体"],
        "&lt;a&amp;b&gt;",
        "text"
    ),
    380,
    Text,
    Text,
    from_html_entity
);
simple_op!(
    EscapeUnicodeCharacters,
    "escape_unicode_characters",
    info!(
        "encoding",
        "Escape non-ASCII characters with UTF-16 JSON escapes.",
        ["转义"],
        "A你",
        "text"
    ),
    390,
    Text,
    Text,
    escape_unicode_characters
);
simple_op!(
    UnescapeUnicodeCharacters,
    "unescape_unicode_characters",
    info!(
        "encoding",
        "Decode a JSON-escaped string body.",
        ["转义"],
        "A\\u4f60",
        "text"
    ),
    400,
    Text,
    Text,
    unescape_unicode_characters
);
simple_op!(
    ToBase45,
    "to_base45",
    info!(
        "encoding",
        "Encode bytes with the RFC 9285 alphabet.",
        ["编码"],
        "AB",
        "text"
    ),
    410,
    Bytes,
    Text,
    to_base45
);
simple_op!(
    FromBase45,
    "from_base45",
    info!(
        "encoding",
        "Decode RFC 9285 text, preserving spaces.",
        ["解码"],
        "BB8",
        "text"
    ),
    420,
    Text,
    Bytes,
    from_base45
);

fn to_binary(d: Vec<u8>, m: usize, a: &ToBinary) -> Result<Vec<u8>> {
    if d.iter().any(|&x| usize::from(x) >= 1 << a.bits) {
        return Err(bad("Byte exceeds bit width"));
    }
    join(
        d.iter().map(|b| format!("{b:0width$b}", width = a.bits)),
        a.delimiter.separator(),
        m,
    )
}
fn to_octal(d: Vec<u8>, m: usize, a: &ToOctal) -> Result<Vec<u8>> {
    join(
        d.iter().map(|b| format!("{b:03o}")),
        a.delimiter.separator(),
        m,
    )
}
fn to_decimal(d: Vec<u8>, m: usize, a: &ToDecimal) -> Result<Vec<u8>> {
    join(d.iter().map(u8::to_string), a.delimiter.separator(), m)
}
fn from_binary(d: Vec<u8>, m: usize, a: &FromBinary) -> Result<Vec<u8>> {
    let mut result = Buffer::new(m);
    let (mut byte, mut n) = (0u8, 0);
    for token in a.delimiter.tokens(&d)? {
        for b in token.bytes() {
            if !matches!(b, b'0' | b'1') {
                return Err(bad("Expected 0 or 1"));
            }
            byte = byte << 1 | (b - b'0');
            n += 1;
            if n == a.bits {
                result.push(&[byte])?;
                byte = 0;
                n = 0
            }
        }
    }
    if n != 0 {
        return Err(bad("Incomplete binary byte"));
    }
    Ok(result.bytes)
}
fn parse_bytes(d: &[u8], m: usize, base: u32, sep: Sep) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for token in sep.tokens(d)? {
        out.push(&[u8::from_str_radix(token, base).map_err(bad)?])?
    }
    Ok(out.bytes)
}
fn from_decimal(d: Vec<u8>, m: usize, a: &FromDecimal) -> Result<Vec<u8>> {
    parse_bytes(&d, m, 10, a.delimiter)
}
fn from_octal(d: Vec<u8>, m: usize, a: &FromOctal) -> Result<Vec<u8>> {
    parse_bytes(&d, m, 8, a.delimiter)
}
fn to_charcode(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    join(utf8(&d)?.chars().map(|c| format!("{:x}", c as u32)), " ", m)
}
fn from_charcode(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for token in utf8(&d)?.split_whitespace() {
        let c = char::from_u32(u32::from_str_radix(token, 16).map_err(bad)?)
            .ok_or_else(|| bad("Invalid Unicode scalar"))?;
        out.push(c.encode_utf8(&mut [0; 4]).as_bytes())?;
    }
    Ok(out.bytes)
}
fn radix(n: u8) -> Result<()> {
    if (2..=36).contains(&n) {
        Ok(())
    } else {
        Err(arg("Expected radix 2..36"))
    }
}
fn to_base(d: Vec<u8>, m: usize, a: &ToBase) -> Result<Vec<u8>> {
    let number = utf8(&d)?.trim().parse::<i128>().map_err(bad)?;
    let mut n = number.unsigned_abs();
    let mut digits = vec![];
    loop {
        digits.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(n % a.radix as u128) as usize]);
        n /= a.radix as u128;
        if n == 0 {
            break;
        }
    }
    if number < 0 {
        digits.push(b'-')
    }
    digits.reverse();
    output(digits, m)
}
fn from_base(d: Vec<u8>, m: usize, a: &FromBase) -> Result<Vec<u8>> {
    output(
        i128::from_str_radix(utf8(&d)?.trim(), a.radix.into())
            .map_err(bad)?
            .to_string(),
        m,
    )
}
fn to_html_entity(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for &c in &d {
        out.push(match c {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'"' => b"&quot;",
            b'\'' => b"&#39;",
            _ => std::slice::from_ref(&c),
        })?
    }
    utf8(&d)?;
    Ok(out.bytes)
}
fn from_html_entity(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(html_escape::decode_html_entities(utf8(&d)?).into_owned(), m)
}
fn escape_unicode_characters(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        if (' '..='~').contains(&c) {
            if matches!(c, '\\' | '"') {
                out.push(b"\\")?
            }
            out.push(&[c as u8])?
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(out, "\\u{unit:04x}").map_err(|_| limit("output", m))?
            }
        }
    }
    Ok(out.bytes)
}
fn unescape_unicode_characters(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let raw = format!("\"{}\"", utf8(&d)?);
    output(serde_json::from_str::<String>(&raw).map_err(bad)?, m)
}
const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
fn to_base45(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for pair in d.chunks(2) {
        let mut n = pair.iter().fold(0usize, |x, b| x * 256 + *b as usize);
        for _ in 0..=pair.len() {
            out.push(&[ALPHABET[n % 45]])?;
            n /= 45
        }
    }
    Ok(out.bytes)
}
fn from_base45(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for part in d.chunks(3) {
        let mut n = 0usize;
        for b in part.iter().rev() {
            n = n * 45
                + ALPHABET
                    .iter()
                    .position(|c| c == b)
                    .ok_or_else(|| bad("Invalid Base45 digit"))?
        }
        match part.len() {
            3 if n <= 65535 => out.push(&(n as u16).to_be_bytes())?,
            2 if n <= 255 => out.push(&[n as u8])?,
            _ => return Err(bad("Invalid Base45 group")),
        }
    }
    Ok(out.bytes)
}
