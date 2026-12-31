use super::*;
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToPunycode {
    domain: bool,
}

inventory::submit! {Registration::new::<ToPunycode>("to_punycode",1740,Text,Text).with_metadata(info!("encoding","Encode Unicode using RFC 3492.",["编码"],"bücher","text"))}
impl Operation for ToPunycode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_punycode(data, max, self)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromPunycode {
    domain: bool,
}

inventory::submit! {Registration::new::<FromPunycode>("from_punycode",1750,Text,Text).with_metadata(info!("encoding","Decode an RFC 3492 string.",["编码"],"bcher-kva","text"))}
impl Operation for FromPunycode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_punycode(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct EncodeText {
    encoding: Charset,
}
impl Default for EncodeText {
    fn default() -> Self {
        Self {
            encoding: Charset::Utf8,
        }
    }
}
inventory::submit! {Registration::new::<EncodeText>("encode_text",1760,Text,Bytes).with_metadata(info!("encoding","Encode Unicode into a chosen character set.",["编码"],"你好","text"))}
impl Operation for EncodeText {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        encode_text(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DecodeText {
    encoding: Charset,
}
impl Default for DecodeText {
    fn default() -> Self {
        Self {
            encoding: Charset::Utf8,
        }
    }
}
inventory::submit! {Registration::new::<DecodeText>("decode_text",1770,Bytes,Text).with_metadata(info!("encoding","Decode bytes using the selected character set.",["编码"],"hello","text"))}
impl Operation for DecodeText {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        decode_text(data, max, self)
    }
}
simple_op!(
    ToBraille,
    "to_braille",
    info!(
        "encoding",
        "Map Braille ASCII into six-dot cells.",
        ["编码"],
        "ABC",
        "text"
    ),
    1780,
    Text,
    Text,
    to_braille
);
simple_op!(
    FromBraille,
    "from_braille",
    info!(
        "encoding",
        "Read six-dot Braille as uppercase ASCII.",
        ["编码"],
        "⠁⠃⠉",
        "text"
    ),
    1790,
    Text,
    Text,
    from_braille
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToHexContent {
    convert: Convert,
    spaces: bool,
}
impl Default for ToHexContent {
    fn default() -> Self {
        Self {
            convert: Convert::Special,
            spaces: false,
        }
    }
}
inventory::submit! {Registration::new::<ToHexContent>("to_hex_content",1800,Bytes,Text).with_metadata(info!("encoding","Mix printable characters and delimited hex bytes.",["编码"],"A\nB","text"))}
impl Operation for ToHexContent {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_hex_content(data, max, self)
    }
}
simple_op!(
    FromHexContent,
    "from_hex_content",
    info!(
        "encoding",
        "Read text with inline hex byte sequences.",
        ["编码"],
        "A|0a|B",
        "text"
    ),
    1810,
    Text,
    Bytes,
    from_hex_content
);

fn to_punycode(d: Vec<u8>, m: usize, a: &ToPunycode) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    if s.len() > 16384 {
        return Err(limit("Punycode input", 16384));
    }
    let value = if a.domain {
        idna::domain_to_ascii_strict(s).map_err(bad)?
    } else {
        idna::punycode::encode_str(s).ok_or_else(|| bad("Invalid Punycode input"))?
    };
    output(value, m)
}
fn from_punycode(d: Vec<u8>, m: usize, a: &FromPunycode) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    if s.len() > 65536 {
        return Err(limit("Punycode input", 65536));
    }
    let value = if a.domain {
        let (v, status) = idna::domain_to_unicode(s);
        status.map_err(bad)?;
        v
    } else {
        idna::punycode::decode_to_string(s).ok_or_else(|| bad("Invalid Punycode"))?
    };
    output(value, m)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Charset {
    #[serde(rename = "UTF-8")]
    Utf8,
    #[serde(rename = "UTF-16LE")]
    Le,
    #[serde(rename = "UTF-16BE")]
    Be,
    #[serde(rename = "Windows-1252")]
    Latin,
    #[serde(rename = "GBK")]
    Gbk,
    #[serde(rename = "GB18030")]
    Gb18030,
    #[serde(rename = "Big5")]
    Big5,
    #[serde(rename = "Shift_JIS")]
    Sjis,
    #[serde(rename = "EUC-KR")]
    Kr,
    #[serde(rename = "Windows-1251")]
    Cyrillic,
    #[serde(rename = "ISO-8859-1")]
    Latin1,
    #[serde(rename = "ASCII")]
    Ascii,
}
impl Charset {
    fn codec(&self) -> &'static encoding_rs::Encoding {
        use encoding_rs::*;
        match self {
            Self::Utf8 => UTF_8,
            Self::Le => UTF_16LE,
            Self::Be => UTF_16BE,
            Self::Latin => WINDOWS_1252,
            Self::Gbk => GBK,
            Self::Gb18030 => GB18030,
            Self::Big5 => BIG5,
            Self::Sjis => SHIFT_JIS,
            Self::Kr => EUC_KR,
            Self::Cyrillic => WINDOWS_1251,
            Self::Latin1 | Self::Ascii => unreachable!(),
        }
    }
}
fn encode_text(d: Vec<u8>, m: usize, a: &EncodeText) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    let mut b = Buffer::new(m);
    match a.encoding {
        Charset::Le | Charset::Be => {
            for unit in s.encode_utf16() {
                let bytes = if matches!(a.encoding, Charset::Le) {
                    unit.to_le_bytes()
                } else {
                    unit.to_be_bytes()
                };
                b.push(&bytes)?
            }
        }
        Charset::Ascii | Charset::Latin1 => {
            for c in s.chars() {
                if matches!(a.encoding, Charset::Ascii) && !c.is_ascii() {
                    return Err(bad("Not ASCII"));
                }
                b.push(&[u8::try_from(c).map_err(bad)?])?
            }
        }
        _ => {
            let (bytes, _, err) = a.encoding.codec().encode(s);
            if err {
                return Err(bad("Unrepresentable character"));
            }
            b.push(&bytes)?
        }
    }
    Ok(b.bytes)
}
fn decode_text(d: Vec<u8>, m: usize, a: &DecodeText) -> Result<Vec<u8>> {
    match a.encoding {
        Charset::Ascii => {
            if d.is_ascii() {
                output(d, m)
            } else {
                Err(bad("Not ASCII"))
            }
        }
        Charset::Latin1 => output(d.into_iter().map(char::from).collect::<String>(), m),
        _ => output(
            a.encoding
                .codec()
                .decode_without_bom_handling_and_without_replacement(&d)
                .ok_or_else(|| bad("Invalid encoded text"))?
                .into_owned(),
            m,
        ),
    }
}
const BRAILLE: [u8; 64] = [
    0, 46, 16, 60, 43, 41, 47, 4, 55, 62, 33, 44, 32, 36, 40, 12, 52, 2, 6, 18, 50, 34, 22, 54, 38,
    20, 49, 48, 35, 63, 28, 57, 8, 1, 3, 9, 25, 17, 11, 27, 19, 10, 26, 5, 7, 13, 29, 21, 15, 31,
    23, 14, 30, 37, 39, 58, 45, 61, 53, 42, 51, 59, 24, 56,
];
fn to_braille(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        let v = match c.to_ascii_uppercase() {
            x @ (' '..='_') => char::from_u32(0x2800 + BRAILLE[x as usize - 32] as u32).unwrap(),
            _ => c,
        };
        out.push(v.encode_utf8(&mut [0; 4]).as_bytes())?
    }
    Ok(out.bytes)
}
fn from_braille(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(
        utf8(&d)?
            .chars()
            .map(|c| {
                if ('\u{2800}'..='\u{283f}').contains(&c) {
                    (32 + BRAILLE.iter().position(|&p| p == c as u8).unwrap() as u8) as char
                } else {
                    c
                }
            })
            .collect::<String>(),
        m,
    )
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Convert {
    #[serde(rename = "Only special chars")]
    Special,
    #[serde(rename = "Only special chars including spaces")]
    Spaces,
    #[serde(rename = "All chars")]
    All,
}
fn to_hex_content(d: Vec<u8>, m: usize, a: &ToHexContent) -> Result<Vec<u8>> {
    let mut b = Buffer::new(m);
    let mut open = false;
    for c in d {
        let escape = matches!(a.convert, Convert::All)
            || c == b'|'
            || !(32..=126).contains(&c)
            || c == 32 && matches!(a.convert, Convert::Spaces);
        if escape != open {
            b.push(b"|")?
        } else if escape && a.spaces {
            b.push(b" ")?
        }
        open = escape;
        if escape {
            write!(b, "{c:02x}").map_err(|_| limit("output", m))?
        } else {
            b.push(&[c])?
        }
    }
    if open {
        b.push(b"|")?
    }
    Ok(b.bytes)
}
fn from_hex_content(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut b = Buffer::new(m);
    let mut open = false;
    for (i, part) in utf8(&d)?.split('|').enumerate() {
        open = i % 2 == 1;
        if open {
            b.push(&hex::decode(part.split_whitespace().collect::<String>()).map_err(bad)?)?
        } else {
            b.push(part.as_bytes())?
        }
    }
    if open {
        return Err(bad("Unclosed hex block"));
    }
    Ok(b.bytes)
}
