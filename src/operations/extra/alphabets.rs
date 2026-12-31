use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBase62 {
    alphabet: Base62,
}
impl Default for ToBase62 {
    fn default() -> Self {
        Self {
            alphabet: Base62::Standard,
        }
    }
}
inventory::submit! {Registration::new::<ToBase62>("to_base62",1660,Bytes,Text).with_metadata(info!("encoding","Encode bytes with a selectable 62-character alphabet.",["编码"],"A","text"))}
impl Operation for ToBase62 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_base62(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBase62 {
    alphabet: Base62,
}
impl Default for FromBase62 {
    fn default() -> Self {
        Self {
            alphabet: Base62::Standard,
        }
    }
}
inventory::submit! {Registration::new::<FromBase62>("from_base62",1670,Text,Bytes).with_metadata(info!("encoding","Decode a selectable 62-character alphabet.",["编码"],"13","text"))}
impl Operation for FromBase62 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_base62(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBase85 {
    alphabet: Base85,
    #[schemars(length(min = 1))]
    include_delimiter: bool,
}
impl Default for ToBase85 {
    fn default() -> Self {
        Self {
            alphabet: Base85::Ascii,
            include_delimiter: false,
        }
    }
}
inventory::submit! {Registration::new::<ToBase85>("to_base85",1680,Bytes,Text).with_metadata(info!("encoding","Encode bytes as ASCII85.",["编码"],"hello","text"))}
impl Operation for ToBase85 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_base85(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBase85 {
    alphabet: Base85,
    remove_non_alphabet: bool,
    zero: String,
}
impl Default for FromBase85 {
    fn default() -> Self {
        Self {
            alphabet: Base85::Ascii,
            remove_non_alphabet: true,
            zero: "z".into(),
        }
    }
}
inventory::submit! {Registration::new::<FromBase85>("from_base85",1690,Text,Bytes).with_metadata(info!("encoding","Decode plain or delimited ASCII85.",["编码"],"BOu!rDZ","text"))}
impl Operation for FromBase85 {
    fn validate(&self) -> Result<()> {
        if self.zero == "z" || self.zero.is_empty() {
            Ok(())
        } else {
            Err(arg("Expected z or empty"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_base85(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToFloat {
    endianness: Order,
    size: Precision,
    delimiter: Separator,
}
impl Default for ToFloat {
    fn default() -> Self {
        Self {
            endianness: Order::Big,
            size: Precision::Single,
            delimiter: Separator::Space,
        }
    }
}
inventory::submit! {Registration::new::<ToFloat>("to_float",1700,Bytes,Text).with_metadata(info!("encoding","Interpret bytes as IEEE 754 values.",["编码"],"3fc00000","hex"))}
impl Operation for ToFloat {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_float(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromFloat {
    endianness: Order,
    size: Precision,
    delimiter: Separator,
}
impl Default for FromFloat {
    fn default() -> Self {
        Self {
            endianness: Order::Big,
            size: Precision::Single,
            delimiter: Separator::Space,
        }
    }
}
inventory::submit! {Registration::new::<FromFloat>("from_float",1710,Text,Bytes).with_metadata(info!("encoding","Write IEEE 754 floating point bytes.",["编码"],"1.5","text"))}
impl Operation for FromFloat {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_float(data, max, self)
    }
}
simple_op!(
    VarintEncode,
    "varint_encode",
    info!(
        "encoding",
        "Pack an unsigned integer as a VarInt.",
        ["编码"],
        "300",
        "text"
    ),
    1720,
    Text,
    Bytes,
    varint_encode
);
simple_op!(
    VarintDecode,
    "varint_decode",
    info!(
        "encoding",
        "Unpack a canonical unsigned VarInt.",
        ["编码"],
        "ac02",
        "hex"
    ),
    1730,
    Bytes,
    Text,
    varint_decode
);

#[derive(Serialize, Deserialize, JsonSchema)]
enum Base62 {
    #[serde(rename = "0-9A-Za-z")]
    Standard,
    #[serde(rename = "0-9a-zA-Z")]
    Lower,
}
impl Base62 {
    fn table(&self) -> &[u8] {
        match self {
            Self::Standard => b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            Self::Lower => b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        }
    }
}
fn base_convert(data: &[u8], alphabet: &Base62, m: usize, encode: bool) -> Result<Vec<u8>> {
    let bound = if encode { 16384 } else { 22500 };
    if data.len() > bound {
        return Err(limit("base62 input", bound));
    }
    let table = alphabet.table();
    let (src, dst, zero) = if encode {
        (256, 62, 0)
    } else {
        (62, 256, b'0')
    };
    let zeros = data.iter().take_while(|&&v| v == zero).count();
    check(m, zeros)?;
    let mut digits = vec![];
    for &byte in &data[zeros..] {
        let mut n = if encode {
            byte as u32
        } else {
            table
                .iter()
                .position(|&ch| byte == ch)
                .ok_or_else(|| bad("Invalid Base62 digit"))? as u32
        };
        for v in &mut digits {
            n += u32::from(*v) * src;
            *v = (n % dst) as u8;
            n /= dst
        }
        while n != 0 {
            digits.push((n % dst) as u8);
            n /= dst
        }
        check(m, zeros + digits.len())?;
    }
    digits.resize(digits.len() + zeros, 0);
    digits.reverse();
    if encode {
        for v in &mut digits {
            *v = table[*v as usize]
        }
    }
    Ok(digits)
}
fn to_base62(d: Vec<u8>, m: usize, a: &ToBase62) -> Result<Vec<u8>> {
    base_convert(&d, &a.alphabet, m, true)
}
fn from_base62(d: Vec<u8>, m: usize, a: &FromBase62) -> Result<Vec<u8>> {
    base_convert(&d, &a.alphabet, m, false)
}

#[derive(Serialize, Deserialize, JsonSchema)]
enum Base85 {
    #[serde(rename = "!-u")]
    Ascii,
}
fn to_base85(d: Vec<u8>, m: usize, a: &ToBase85) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    if d.is_empty() {
        return Ok(vec![]);
    }
    if a.include_delimiter {
        out.push(b"<~")?
    }
    for chunk in d.chunks(4) {
        let mut group = [0; 4];
        group[..chunk.len()].copy_from_slice(chunk);
        let mut n = u32::from_be_bytes(group);
        if n == 0 && chunk.len() == 4 {
            out.push(b"z")?;
            continue;
        }
        let mut block = [0; 5];
        for c in block.iter_mut().rev() {
            *c = (n % 85) as u8 + 33;
            n /= 85
        }
        out.push(&block[..chunk.len() + 1])?
    }
    if a.include_delimiter {
        out.push(b"~>")?
    }
    Ok(out.bytes)
}
fn from_base85(d: Vec<u8>, m: usize, a: &FromBase85) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let s = d.trim_ascii();
    let s = if let Some(body) = s.strip_prefix(b"<~") {
        body.strip_suffix(b"~>")
            .ok_or_else(|| bad("Missing ASCII85 delimiter"))?
    } else {
        s
    };
    let mut n = 0u64;
    let mut len = 0;
    for &ch in s {
        if ch == b'z' && a.zero == "z" {
            if len != 0 {
                return Err(bad("Unexpected z"));
            }
            out.push(&[0; 4])?;
            continue;
        }
        if !(33..=117).contains(&ch) {
            if a.remove_non_alphabet {
                continue;
            }
            return Err(bad("Invalid ASCII85 digit"));
        }
        n = n * 85 + u64::from(ch - 33);
        len += 1;
        if len == 5 {
            out.push(&u32::try_from(n).map_err(bad)?.to_be_bytes())?;
            n = 0;
            len = 0
        }
    }
    if len == 1 {
        return Err(bad("Incomplete ASCII85 block"));
    }
    if len > 1 {
        for _ in len..5 {
            n = n * 85 + 84
        }
        out.push(&u32::try_from(n).map_err(bad)?.to_be_bytes()[..len - 1])?
    }
    Ok(out.bytes)
}

#[derive(Serialize, Deserialize, JsonSchema)]
enum Order {
    #[serde(rename = "Big Endian")]
    Big,
    #[serde(rename = "Little Endian")]
    Little,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Precision {
    #[serde(rename = "Float (4 bytes)")]
    Single,
    #[serde(rename = "Double (8 bytes)")]
    Double,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Separator {
    Space,
    Line,
    Comma,
    Tab,
    Semicolon,
    Colon,
}
impl Separator {
    fn value(&self) -> &str {
        match self {
            Self::Space => " ",
            Self::Line => "\n",
            Self::Comma => ",",
            Self::Tab => "\t",
            Self::Semicolon => ";",
            Self::Colon => ":",
        }
    }
}
fn to_float(mut d: Vec<u8>, m: usize, a: &ToFloat) -> Result<Vec<u8>> {
    let size = match a.size {
        Precision::Single => 4,
        Precision::Double => 8,
    };
    if !d.len().is_multiple_of(size) {
        return Err(bad("Incomplete float"));
    }
    let mut out = Buffer::new(m);
    for (i, chunk) in d.chunks_mut(size).enumerate() {
        if i > 0 {
            out.push(a.delimiter.value().as_bytes())?
        }
        if matches!(a.endianness, Order::Little) {
            chunk.reverse()
        }
        let s = match a.size {
            Precision::Single => f32::from_be_bytes(chunk.try_into().unwrap()).to_string(),
            Precision::Double => f64::from_be_bytes(chunk.try_into().unwrap()).to_string(),
        };
        if matches!(s.as_str(), "NaN" | "inf" | "-inf") {
            return Err(bad("Nonfinite float"));
        }
        out.push(s.as_bytes())?
    }
    Ok(out.bytes)
}
fn from_float(d: Vec<u8>, m: usize, a: &FromFloat) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let s = utf8(&d)?.trim();
    if s.is_empty() {
        return Ok(vec![]);
    }
    for token in s.split(a.delimiter.value()) {
        let x = token.trim().parse::<f64>().map_err(bad)?;
        if !x.is_finite() || matches!(a.size, Precision::Single) && !(x as f32).is_finite() {
            return Err(bad("Nonfinite float"));
        }
        let mut bytes = match a.size {
            Precision::Single => (x as f32).to_be_bytes().to_vec(),
            Precision::Double => x.to_be_bytes().to_vec(),
        };
        if matches!(a.endianness, Order::Little) {
            bytes.reverse()
        }
        out.push(&bytes)?
    }
    Ok(out.bytes)
}
fn varint_encode(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut n = utf8(&d)?.trim().parse::<u128>().map_err(bad)?;
    let mut out = Buffer::new(m);
    while n >= 128 {
        out.push(&[n as u8 | 128])?;
        n >>= 7
    }
    out.push(&[n as u8])?;
    Ok(out.bytes)
}
fn varint_decode(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut n = 0u128;
    for (i, &b) in d.iter().enumerate() {
        if i > 18 || i == 18 && b > 3 {
            return Err(bad("VarInt overflow"));
        }
        n |= u128::from(b & 127) << (7 * i);
        if b < 128 {
            if i + 1 != d.len() || i > 0 && b == 0 {
                return Err(bad("Noncanonical VarInt"));
            }
            return output(n.to_string(), m);
        }
    }
    Err(bad("Incomplete VarInt"))
}
