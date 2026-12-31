use super::*;
simple_op!(
    ToBase92,
    "to_base92",
    info!(
        "encoding",
        "Encode bytes as Base92.",
        ["编码"],
        "Hello!!",
        "text"
    ),
    2460,
    Bytes,
    Text,
    to_base92
);
simple_op!(
    FromBase92,
    "from_base92",
    info!(
        "encoding",
        "Decode Base92 to bytes.",
        ["编码"],
        "8y2",
        "text"
    ),
    2470,
    Bytes,
    Bytes,
    from_base92
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct EncodeNetbiosName {
    #[schemars(range(min = 0, max = 240))]
    offset: u8,
}
impl Default for EncodeNetbiosName {
    fn default() -> Self {
        Self { offset: 65 }
    }
}
inventory::submit! {Registration::new::<EncodeNetbiosName>("encode_netbios_name",2480,Bytes,Bytes).with_metadata(info!("encoding","Encode a NetBIOS name.",["编码"],"The NetBIOS name","text"))}
impl Operation for EncodeNetbiosName {
    fn validate(&self) -> Result<()> {
        if !(0..=240).contains(&self.offset) {
            return Err(arg("offset must be 0..240"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        encode_netbios_name(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DecodeNetbiosName {
    #[schemars(range(min = 0, max = 240))]
    offset: u8,
}
impl Default for DecodeNetbiosName {
    fn default() -> Self {
        Self { offset: 65 }
    }
}
inventory::submit! {Registration::new::<DecodeNetbiosName>("decode_netbios_name",2490,Bytes,Bytes).with_metadata(info!("encoding","Decode a NetBIOS name.",["编码"],"FEGIGFCAEOGFHEECEJEPFDCAGOGBGNGF","text"))}
impl Operation for DecodeNetbiosName {
    fn validate(&self) -> Result<()> {
        if !(0..=240).contains(&self.offset) {
            return Err(arg("offset must be 0..240"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        decode_netbios_name(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Or {
    key: Key,
}
impl Default for Or {
    fn default() -> Self {
        Self {
            key: Key::Hex(String::new()),
        }
    }
}
inventory::submit! {Registration::new::<Or>("or",2500,Bytes,Bytes).with_metadata(info!("binary","Apply OR to bytes.",["字节"],"ABC","text"))}
impl Operation for Or {
    fn validate(&self) -> Result<()> {
        self.key.bytes()?;
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        byte_op(data, max, &self.key, "or", Scheme::Standard, false)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct And {
    key: Key,
}
impl Default for And {
    fn default() -> Self {
        Self {
            key: Key::Hex(String::new()),
        }
    }
}
inventory::submit! {Registration::new::<And>("and",2510,Bytes,Bytes).with_metadata(info!("binary","Apply AND to bytes.",["字节"],"ABC","text"))}
impl Operation for And {
    fn validate(&self) -> Result<()> {
        self.key.bytes()?;
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        byte_op(data, max, &self.key, "and", Scheme::Standard, false)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Add {
    key: Key,
}
impl Default for Add {
    fn default() -> Self {
        Self {
            key: Key::Hex(String::new()),
        }
    }
}
inventory::submit! {Registration::new::<Add>("add",2520,Bytes,Bytes).with_metadata(info!("binary","Apply ADD to bytes.",["字节"],"ABC","text"))}
impl Operation for Add {
    fn validate(&self) -> Result<()> {
        self.key.bytes()?;
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        byte_op(data, max, &self.key, "add", Scheme::Standard, false)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Sub {
    key: Key,
}
impl Default for Sub {
    fn default() -> Self {
        Self {
            key: Key::Hex(String::new()),
        }
    }
}
inventory::submit! {Registration::new::<Sub>("sub",2530,Bytes,Bytes).with_metadata(info!("binary","Apply SUB to bytes.",["字节"],"ABC","text"))}
impl Operation for Sub {
    fn validate(&self) -> Result<()> {
        self.key.bytes()?;
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        byte_op(data, max, &self.key, "sub", Scheme::Standard, false)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Xor {
    key: Key,
    scheme: Scheme,
    null_preserving: bool,
}
impl Default for Xor {
    fn default() -> Self {
        Self {
            key: Key::Hex(String::new()),
            scheme: Scheme::Standard,
            null_preserving: false,
        }
    }
}
inventory::submit! {Registration::new::<Xor>("xor",2540,Bytes,Bytes).with_metadata(info!("binary","Apply XOR to bytes.",["字节"],"ABC","text"))}
impl Operation for Xor {
    fn validate(&self) -> Result<()> {
        self.key.bytes()?;
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        byte_op(
            data,
            max,
            &self.key,
            "xor",
            self.scheme,
            self.null_preserving,
        )
    }
}
simple_op!(
    Not,
    "not",
    info!("binary", "Apply NOT to bytes.", ["字节"], "ABC", "text"),
    2550,
    Bytes,
    Bytes,
    not
);

fn glyph(v: u32) -> u8 {
    match v {
        0 => b'!',
        1..=61 => v as u8 + 34,
        _ => v as u8 + 35,
    }
}
fn pair(out: &mut Buffer, v: u32) -> Result<()> {
    out.push(&[glyph(v / 91), glyph(v % 91)])
}
fn to_base92(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let (mut acc, mut n) = (0u32, 0);
    for b in d {
        acc = acc << 8 | u32::from(b);
        n += 8;
        if n >= 13 {
            n -= 13;
            pair(&mut out, (acc >> n) & 8191)?;
        }
    }
    acc &= (1 << n) - 1;
    if n >= 7 {
        pair(&mut out, acc << (13 - n))?
    } else if n > 0 {
        out.push(&[glyph(acc << (6 - n))])?
    }
    Ok(out.bytes)
}
fn from_base92(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fn index(x: u8) -> Result<u32> {
        Ok(match x {
            b'!' => 0,
            b'#'..=b'_' => x - 34,
            b'a'..=b'}' => x - 35,
            _ => return Err(bad("Invalid Base92 character")),
        }
        .into())
    }
    let mut out = Buffer::new(m);
    let (mut acc, mut n) = (0u32, 0);
    for chunk in d.chunks(2) {
        let (x, k) = if chunk.len() == 2 {
            (index(chunk[0])? * 91 + index(chunk[1])?, 13)
        } else {
            (index(chunk[0])?, 6)
        };
        if x >= 1 << k {
            return Err(bad("Invalid Base92 group"));
        }
        acc = acc << k | x;
        n += k;
        while n >= 8 {
            n -= 8;
            out.push(&[(acc >> n) as u8])?;
        }
    }
    if acc & ((1 << n) - 1) != 0
        || d.len() != out.bytes.len() * 8 / 13 * 2 + (out.bytes.len() * 8 % 13).div_ceil(6).min(2)
    {
        return Err(bad("Invalid Base92 padding"));
    }
    Ok(out.bytes)
}
fn encode_netbios_name(mut d: Vec<u8>, m: usize, a: &EncodeNetbiosName) -> Result<Vec<u8>> {
    if d.len() > 16 {
        return Err(bad("NetBIOS name exceeds 16 bytes"));
    }
    d.resize(16, b' ');
    output(
        d.into_iter()
            .flat_map(|b| [a.offset + (b >> 4), a.offset + (b & 15)])
            .collect::<Vec<_>>(),
        m,
    )
}
fn decode_netbios_name(d: Vec<u8>, m: usize, a: &DecodeNetbiosName) -> Result<Vec<u8>> {
    if d.len() > 32 || !d.len().is_multiple_of(2) || d.iter().any(|b| b.wrapping_sub(a.offset) > 15)
    {
        return Err(bad("Invalid NetBIOS name"));
    }
    let mut v: Vec<_> = d
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (p[0] - a.offset) << 4 | (p[1] - a.offset))
        .collect();
    while v.last() == Some(&32) {
        v.pop();
    }
    output(v, m)
}
#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
enum Key {
    Hex(String),
    Typed { option: Encoding, string: String },
}
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy)]
enum Encoding {
    Hex,
    Decimal,
    Binary,
    Base64,
    UTF8,
    Latin1,
}
#[derive(Serialize, Deserialize, JsonSchema, Clone, Copy)]
enum Scheme {
    Standard,
    #[serde(rename = "Input differential")]
    Input,
    #[serde(rename = "Output differential")]
    Output,
    Cascade,
}
impl Key {
    fn bytes(&self) -> Result<Vec<u8>> {
        let (t, s) = match self {
            Self::Hex(s) => (Encoding::Hex, s),
            Self::Typed { option, string } => (*option, string),
        };
        let mut key = match t {
            Encoding::Hex => hex::decode(s.split_whitespace().collect::<String>()).map_err(arg)?,
            Encoding::Base64 => STANDARD.decode(s).map_err(arg)?,
            Encoding::UTF8 => s.as_bytes().to_vec(),
            Encoding::Latin1 => s
                .chars()
                .map(|c| u8::try_from(c as u32).map_err(arg))
                .collect::<Result<_>>()?,
            Encoding::Binary | Encoding::Decimal => s
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|x| !x.is_empty())
                .map(|v| {
                    u8::from_str_radix(v, if matches!(t, Encoding::Binary) { 2 } else { 10 })
                        .map_err(arg)
                })
                .collect::<Result<_>>()?,
        };
        if key.is_empty() {
            key.push(0)
        }
        Ok(key)
    }
}
fn byte_op(
    mut d: Vec<u8>,
    m: usize,
    key: &Key,
    name: &str,
    scheme: Scheme,
    preserve: bool,
) -> Result<Vec<u8>> {
    check(m, d.len())?;
    let mut k = key.bytes()?;
    for i in 0..d.len() {
        let j = i % k.len();
        let x = d[i];
        let b = if matches!(scheme, Scheme::Cascade) {
            d.get(i + 1).copied().unwrap_or(0)
        } else {
            k[j]
        };
        if preserve && (x == 0 || x == b) {
            continue;
        }
        d[i] = match name {
            "xor" => x ^ b,
            "or" => x | b,
            "and" => x & b,
            "add" => x.wrapping_add(b),
            "sub" => x.wrapping_sub(b),
            _ => unreachable!(),
        };
        match scheme {
            Scheme::Input => k[j] = x,
            Scheme::Output => k[j] = d[i],
            _ => {}
        }
    }
    Ok(d)
}
fn not(mut d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    for b in &mut d {
        *b = !*b
    }
    output(d, m)
}
