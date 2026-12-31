use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToMorseCode {
    format: MorseFormat,
    letter: Letter,
    word: Word,
}
impl Default for ToMorseCode {
    fn default() -> Self {
        Self {
            format: MorseFormat::Dash,
            letter: Letter::Space,
            word: Word::Slash,
        }
    }
}
inventory::submit! {Registration::new::<ToMorseCode>("to_morse_code",2220,Text,Text).with_metadata(info!("encoding","Encode International Morse code.",["摩尔斯"],"SOS","text"))}
impl Operation for ToMorseCode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_morse_code(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromMorseCode {
    letter: Letter,
    word: Word,
}
impl Default for FromMorseCode {
    fn default() -> Self {
        Self {
            letter: Letter::Space,
            word: Word::Slash,
        }
    }
}
inventory::submit! {Registration::new::<FromMorseCode>("from_morse_code",2230,Text,Text).with_metadata(info!("encoding","Decode International Morse code.",["摩尔斯"],"... --- ...","text"))}
impl Operation for FromMorseCode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_morse_code(data, max, self)
    }
}
simple_op!(
    PemToHex,
    "pem_to_hex",
    info!(
        "format",
        "Read PEM bodies as hexadecimal text.",
        ["格式"],
        "-----BEGIN DATA-----\nYWJj\n-----END DATA-----",
        "text"
    ),
    2240,
    Text,
    Text,
    pem_to_hex
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct HexToPem {
    header: String,
}
impl Default for HexToPem {
    fn default() -> Self {
        Self {
            header: "CERTIFICATE".into(),
        }
    }
}
inventory::submit! {Registration::new::<HexToPem>("hex_to_pem",2250,Text,Text).with_metadata(info!("format","Wrap hexadecimal bytes in a PEM envelope.",["格式"],"616263","text"))}
impl Operation for HexToPem {
    fn validate(&self) -> Result<()> {
        label(&self.header).map_err(|_| arg("Invalid PEM header"))
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        hex_to_pem(data, max, self)
    }
}
simple_op!(
    ObjectIdentifierToHex,
    "object_identifier_to_hex",
    info!(
        "format",
        "Encode the contents of an ASN.1 object identifier.",
        ["格式"],
        "1.2.840.113549",
        "text"
    ),
    2260,
    Text,
    Text,
    object_identifier_to_hex
);
simple_op!(
    HexToObjectIdentifier,
    "hex_to_object_identifier",
    info!(
        "format",
        "Decode ASN.1 object identifier contents.",
        ["格式"],
        "2a864886f70d",
        "text"
    ),
    2270,
    Text,
    Text,
    hex_to_object_identifier
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ParseTlv {
    #[schemars(range(min = 1, max = 8))]
    type_size: usize,
    #[schemars(range(min = 1, max = 8))]
    length_size: usize,
    ber: bool,
}
impl Default for ParseTlv {
    fn default() -> Self {
        Self {
            type_size: 1,
            length_size: 1,
            ber: false,
        }
    }
}
inventory::submit! {Registration::new::<ParseTlv>("parse_tlv",2280,Bytes,Text).with_metadata(info!("format","Read type-length-value records as JSON.",["格式"],"01024142","hex"))}
impl Operation for ParseTlv {
    fn validate(&self) -> Result<()> {
        if (1..=8).contains(&self.type_size) && (1..=8).contains(&self.length_size) {
            Ok(())
        } else {
            Err(arg("Expected field sizes of 1..8 bytes"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        parse_tlv(data, max, self)
    }
}

#[derive(Serialize, Deserialize, JsonSchema)]
enum MorseFormat {
    #[serde(rename = "-/.")]
    Dash,
    #[serde(rename = "_/.")]
    Underline,
    #[serde(rename = "Dash/Dot")]
    Title,
    #[serde(rename = "DASH/DOT")]
    Upper,
    #[serde(rename = "dash/dot")]
    Lower,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Letter {
    Space,
    Comma,
    Line,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Word {
    Slash,
    Line,
    Pipe,
}
impl Letter {
    fn sep(&self) -> &str {
        match self {
            Self::Space => " ",
            Self::Comma => ",",
            Self::Line => "\n",
        }
    }
}
impl Word {
    fn sep(&self) -> &str {
        match self {
            Self::Slash => " / ",
            Self::Line => "\n",
            Self::Pipe => " | ",
        }
    }
}
const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?!/-";
const CODES: [&str; 42] = [
    ".-", "-...", "-.-.", "-..", ".", "..-.", "--.", "....", "..", ".---", "-.-", ".-..", "--",
    "-.", "---", ".--.", "--.-", ".-.", "...", "-", "..-", "...-", ".--", "-..-", "-.--", "--..",
    "-----", ".----", "..---", "...--", "....-", ".....", "-....", "--...", "---..", "----.",
    ".-.-.-", "--..--", "..--..", "-.-.--", "-..-.", "-....-",
];
fn to_morse_code(d: Vec<u8>, m: usize, a: &ToMorseCode) -> Result<Vec<u8>> {
    let (dash, dot) = match a.format {
        MorseFormat::Dash => ("-", "."),
        MorseFormat::Underline => ("_", "."),
        MorseFormat::Title => ("Dash", "Dot"),
        MorseFormat::Upper => ("DASH", "DOT"),
        MorseFormat::Lower => ("dash", "dot"),
    };
    let mut out = Buffer::new(m);
    for (i, word) in utf8(&d)?.split_whitespace().enumerate() {
        if i != 0 {
            out.push(a.word.sep().as_bytes())?
        }
        for (j, b) in word.bytes().enumerate() {
            if j != 0 {
                out.push(a.letter.sep().as_bytes())?
            }
            let idx = LETTERS
                .iter()
                .position(|&x| x == b.to_ascii_uppercase())
                .ok_or_else(|| bad("Unsupported Morse character"))?;
            for c in CODES[idx].bytes() {
                out.push(if c == b'-' {
                    dash.as_bytes()
                } else {
                    dot.as_bytes()
                })?
            }
        }
    }
    Ok(out.bytes)
}
fn from_morse_code(d: Vec<u8>, m: usize, a: &FromMorseCode) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let s = utf8(&d)?
        .to_ascii_lowercase()
        .replace("dash", "-")
        .replace("dot", ".")
        .replace('_', "-");
    for (i, word) in s.trim().split(a.word.sep().trim_matches(' ')).enumerate() {
        if i != 0 {
            out.push(b" ")?
        }
        for token in word.trim().split(a.letter.sep()).filter(|x| !x.is_empty()) {
            let n = CODES
                .iter()
                .position(|&x| x == token.trim())
                .ok_or_else(|| bad("Invalid Morse sequence"))?;
            out.push(&[LETTERS[n]])?
        }
    }
    Ok(out.bytes)
}
fn label(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 100
        || s.trim() != s
        || !s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'-'))
    {
        Err(bad("Invalid PEM label"))
    } else {
        Ok(())
    }
}
fn bytes(d: &[u8]) -> Result<Vec<u8>> {
    hex::decode(utf8(d)?.split_whitespace().collect::<String>()).map_err(bad)
}
fn hex_to_pem(d: Vec<u8>, m: usize, a: &HexToPem) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    out.push(format!("-----BEGIN {}-----\r\n", a.header).as_bytes())?;
    for chunk in bytes(&d)?.chunks(48) {
        out.push(STANDARD.encode(chunk).as_bytes())?;
        out.push(b"\r\n")?
    }
    out.push(format!("-----END {}-----\r\n", a.header).as_bytes())?;
    Ok(out.bytes)
}
fn pem_to_hex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut lines = utf8(&d)?.lines().map(str::trim).filter(|s| !s.is_empty());
    let mut out = Buffer::new(m);
    let mut first = true;
    while let Some(line) = lines.next() {
        let name = line
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
            .ok_or_else(|| bad("Expected PEM header"))?;
        label(name)?;
        let end = format!("-----END {name}-----");
        let mut text = String::new();
        loop {
            let part = lines.next().ok_or_else(|| bad("Missing PEM footer"))?;
            if part == end {
                break;
            }
            if part.starts_with("-----") {
                return Err(bad("Mismatched PEM label"));
            }
            text.push_str(part);
        }
        if !first {
            out.push(b"\n")?
        }
        first = false;
        let decoded = STANDARD.decode(text).map_err(bad)?;
        check(m, decoded.len() * 2)?;
        out.push(hex::encode(decoded).as_bytes())?
    }
    if first {
        return Err(bad("Missing PEM block"));
    }
    Ok(out.bytes)
}
fn put_arc(mut n: u128, b: &mut Buffer) -> Result<()> {
    let mut bytes = [0; 19];
    let mut i = 18;
    bytes[i] = (n & 127) as u8;
    n >>= 7;
    while n != 0 {
        i -= 1;
        bytes[i] = n as u8 | 128;
        n >>= 7
    }
    b.push(&bytes[i..])
}
fn object_identifier_to_hex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut arcs = utf8(&d)?.trim().split('.').map(|v| {
        if !v.bytes().all(|b| b.is_ascii_digit()) || v.len() > 1 && v.starts_with('0') {
            return Err(bad("Invalid OID arc"));
        }
        v.parse::<u128>().map_err(bad)
    });
    let missing = || bad("Expected at least two arcs");
    let first = arcs.next().ok_or_else(missing)??;
    let second = arcs.next().ok_or_else(missing)??;
    if first > 2 || first < 2 && second >= 40 {
        return Err(bad("Invalid OID root"));
    }
    let mut buf = Buffer::new(m / 2);
    put_arc(
        second
            .checked_add(first * 40)
            .ok_or_else(|| bad("OID overflow"))?,
        &mut buf,
    )?;
    for arc in arcs {
        put_arc(arc?, &mut buf)?
    }
    output(hex::encode(buf.bytes), m)
}
fn hex_to_object_identifier(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut value = 0u128;
    let mut more = false;
    for b in bytes(&d)? {
        if !more && b == 128 {
            return Err(bad("Noncanonical OID arc"));
        }
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add((b & 127).into()))
            .ok_or_else(|| bad("OID overflow"))?;
        more = b & 128 != 0;
        if !more {
            if out.bytes.is_empty() {
                let first = (value / 40).min(2);
                out.push(format!("{first}.{}", value - first * 40).as_bytes())?
            } else {
                out.push(format!(".{value}").as_bytes())?
            }
            value = 0;
        }
    }
    if more || out.bytes.is_empty() {
        return Err(bad("Incomplete OID"));
    }
    Ok(out.bytes)
}
fn take<'a>(s: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (prefix, rest) = s.split_at_checked(n).ok_or_else(|| bad("Truncated TLV"))?;
    *s = rest;
    Ok(prefix)
}
fn parse_tlv(d: Vec<u8>, m: usize, a: &ParseTlv) -> Result<Vec<u8>> {
    let mut s = d.as_slice();
    let mut out = Buffer::new(m);
    out.push(b"[")?;
    while !s.is_empty() {
        let tag = take(&mut s, a.type_size)?;
        let width = if a.ber {
            let first = *s.first().ok_or_else(|| bad("Missing length"))?;
            if first >= 128 {
                take(&mut s, 1)?;
                if !(129..=136).contains(&first) {
                    return Err(bad("Expected definite BER length"));
                }
                (first & 127) as usize
            } else {
                1
            }
        } else {
            a.length_size
        };
        let length = take(&mut s, width)?
            .iter()
            .try_fold(0usize, |v, &b| v.checked_mul(256)?.checked_add(b as usize))
            .ok_or_else(|| bad("Length overflow"))?;
        let value = take(&mut s, length)?;
        check(m, length.saturating_mul(2))?;
        if out.bytes.len() > 1 {
            out.push(b",")?
        }
        out.json(&serde_json::json!({"type":hex::encode(tag),"length":length,"value":hex::encode(value)}))?
    }
    out.push(b"]")?;
    Ok(out.bytes)
}
