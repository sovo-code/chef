use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Mod {
    #[schemars(extend("not"=serde_json::json!({"const":0})))]
    modulus: i64,
    delimiter: Sep,
}
impl Default for Mod {
    fn default() -> Self {
        Self {
            modulus: 2,
            delimiter: Sep::Line,
        }
    }
}
inventory::submit! {Registration::new::<Mod>("mod",2560,Text,Text).with_metadata(info!("numbers","Calculate remainders with an integer modulus.",["数字"],"15\n4\n7","text"))}
impl Operation for Mod {
    fn validate(&self) -> Result<()> {
        if self.modulus == 0 {
            return Err(arg("Zero modulus"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        modulo(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Rot13 {
    lowercase: bool,
    uppercase: bool,
    numbers: bool,
    amount: i32,
}
impl Default for Rot13 {
    fn default() -> Self {
        Self {
            lowercase: true,
            uppercase: true,
            numbers: false,
            amount: 13,
        }
    }
}
inventory::submit! {Registration::new::<Rot13>("rot13",2570,Text,Text).with_metadata(info!("text","Rotate ASCII letters and optional digits.",["文本"],"Abc!","text"))}
impl Operation for Rot13 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        rot13(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Rot47 {
    amount: i32,
}
impl Default for Rot47 {
    fn default() -> Self {
        Self { amount: 47 }
    }
}
inventory::submit! {Registration::new::<Rot47>("rot47",2580,Text,Text).with_metadata(info!("text","Rotate printable ASCII.",["文本"],"Hello","text"))}
impl Operation for Rot47 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        rot47(data, max, self)
    }
}
simple_op!(
    AtbashCipher,
    "atbash_cipher",
    info!("text", "Mirror ASCII letters.", ["文本"], "ABC", "text"),
    2590,
    Text,
    Text,
    atbash_cipher
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Substitute {
    plaintext: String,
    ciphertext: String,
    ignore_case: bool,
}
impl Default for Substitute {
    fn default() -> Self {
        Self {
            plaintext: "ABCDEFGHIJKLMNOPQRSTUVWXYZ".into(),
            ciphertext: "XYZABCDEFGHIJKLMNOPQRSTUVW".into(),
            ignore_case: false,
        }
    }
}
inventory::submit! {Registration::new::<Substitute>("substitute",2600,Text,Text).with_metadata(info!("text","Substitute characters by alphabet.",["文本"],"ABC","text"))}
impl Operation for Substitute {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        substitute(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct A1z26CipherEncode {
    delimiter: Sep,
}
impl Default for A1z26CipherEncode {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<A1z26CipherEncode>("a1z26_cipher_encode",2610,Text,Text).with_metadata(info!("encoding","Encode letters as A1Z26 numbers.",["编码"],"Test","text"))}
impl Operation for A1z26CipherEncode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        a1z26_cipher_encode(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct A1z26CipherDecode {
    delimiter: Sep,
}
impl Default for A1z26CipherDecode {
    fn default() -> Self {
        Self {
            delimiter: Sep::Space,
        }
    }
}
inventory::submit! {Registration::new::<A1z26CipherDecode>("a1z26_cipher_decode",2620,Text,Text).with_metadata(info!("encoding","Decode A1Z26 numbers.",["编码"],"20 5 19 20","text"))}
impl Operation for A1z26CipherDecode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        a1z26_cipher_decode(data, max, self)
    }
}

#[derive(Deserialize, Serialize, JsonSchema)]
enum Sep {
    #[serde(rename = "Line feed")]
    Line,
    Space,
    Comma,
    #[serde(rename = "Semi-colon")]
    Semi,
    Colon,
    #[serde(rename = "CRLF")]
    Crlf,
    Hyphen,
    Tab,
}
impl Sep {
    fn value(&self) -> &'static str {
        match self {
            Self::Line => "\n",
            Self::Space => " ",
            Self::Comma => ",",
            Self::Semi => ";",
            Self::Colon => ":",
            Self::Crlf => "\r\n",
            Self::Hyphen => "-",
            Self::Tab => "\t",
        }
    }
}
// Keep fractional digits in decimal. Only the integer part contributes
// to the quotient for an integral modulus.
fn remainder(token: &str, modulus: i64) -> Option<String> {
    let s = token.strip_prefix(['-', '+']).unwrap_or(token);
    let (mantissa, exp) = match s.split_once(['e', 'E']) {
        Some((v, e)) => (v, e.parse::<i32>().ok()?),
        None => (s, 0),
    };
    if exp.unsigned_abs() > 4096 {
        return None;
    }
    let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits = whole.to_owned();
    digits.push_str(frac);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let split = whole.len() as i64 + i64::from(exp);
    if split < 0 {
        digits.insert_str(0, &"0".repeat((-split) as usize))
    }
    let split = split.max(0) as usize;
    if split > digits.len() {
        digits.push_str(&"0".repeat(split - digits.len()))
    }
    let (int, frac) = digits.split_at(split);
    let frac = frac.trim_end_matches('0');
    let r = int.bytes().fold(0i128, |v, b| {
        (v * 10 + i128::from(b - 48)) % i128::from(modulus)
    });
    let mut result = r.to_string();
    if !frac.is_empty() {
        result.push('.');
        result.push_str(frac)
    }
    if token.starts_with('-') && result != "0" {
        result.insert(0, '-')
    }
    Some(result)
}
fn modulo(d: Vec<u8>, m: usize, a: &Mod) -> Result<Vec<u8>> {
    join(
        utf8(&d)?
            .split(a.delimiter.value())
            .filter_map(|v| remainder(v.trim(), a.modulus)),
        " ",
        m,
    )
}
fn rotate(b: u8, base: u8, n: i32, k: i32) -> u8 {
    base + ((i32::from(b - base) + k.rem_euclid(n)) % n) as u8
}
fn rot13(mut d: Vec<u8>, m: usize, a: &Rot13) -> Result<Vec<u8>> {
    utf8(&d)?;
    for b in &mut d {
        *b = match *b {
            b'a'..=b'z' if a.lowercase => rotate(*b, 97, 26, a.amount),
            b'A'..=b'Z' if a.uppercase => rotate(*b, 65, 26, a.amount),
            b'0'..=b'9' if a.numbers => rotate(*b, 48, 10, a.amount),
            _ => *b,
        }
    }
    output(d, m)
}
fn rot47(mut d: Vec<u8>, m: usize, a: &Rot47) -> Result<Vec<u8>> {
    utf8(&d)?;
    for b in &mut d {
        if (33..=126).contains(b) {
            *b = rotate(*b, 33, 94, a.amount)
        }
    }
    output(d, m)
}
fn atbash_cipher(mut d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    utf8(&d)?;
    for b in &mut d {
        *b = match *b {
            65..=90 => 155 - *b,
            97..=122 => 219 - *b,
            _ => *b,
        }
    }
    output(d, m)
}
fn alphabet(s: &str) -> Result<Vec<char>> {
    let mut out = vec![];
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c.is_ascii_alphanumeric() && it.peek() == Some(&'-') {
            it.next();
            if let Some(z) = it.next() {
                if z.is_ascii_alphanumeric() && z >= c {
                    out.extend(c..=z)
                } else {
                    out.extend([c, '-', z])
                }
            } else {
                out.extend([c, '-'])
            }
        } else {
            out.push(c)
        }
        if out.len() > 65536 {
            return Err(arg("Alphabet too long"));
        }
    }
    Ok(out)
}
fn substitute(d: Vec<u8>, m: usize, a: &Substitute) -> Result<Vec<u8>> {
    let x = alphabet(&a.plaintext)?;
    let y = alphabet(&a.ciphertext)?;
    let mut out = Buffer::new(m);
    if x.len() != y.len() {
        out.push(b"Warning: Plaintext and Ciphertext lengths differ\n\n")?
    }
    let dict: std::collections::HashMap<_, _> = x.into_iter().zip(y).collect();
    for c in utf8(&d)?.chars() {
        let mut v = dict.get(&c).copied().unwrap_or(c);
        if a.ignore_case && !dict.contains_key(&c) {
            if c.is_ascii_lowercase() {
                v = dict
                    .get(&c.to_ascii_uppercase())
                    .unwrap_or(&c)
                    .to_ascii_lowercase()
            } else {
                v = dict
                    .get(&c.to_ascii_lowercase())
                    .unwrap_or(&c)
                    .to_ascii_uppercase()
            }
        }
        out.push(v.encode_utf8(&mut [0; 4]).as_bytes())?
    }
    Ok(out.bytes)
}
fn a1z26_cipher_encode(d: Vec<u8>, m: usize, a: &A1z26CipherEncode) -> Result<Vec<u8>> {
    join(
        utf8(&d)?
            .bytes()
            .filter(u8::is_ascii_alphabetic)
            .map(|b| (b.to_ascii_lowercase() - 96).to_string()),
        a.delimiter.value(),
        m,
    )
}
fn a1z26_cipher_decode(d: Vec<u8>, m: usize, a: &A1z26CipherDecode) -> Result<Vec<u8>> {
    if d.is_empty() {
        return Ok(d);
    }
    let mut out = Buffer::new(m);
    for token in utf8(&d)?.split(a.delimiter.value()) {
        let n = token.trim().parse::<u8>().map_err(bad)?;
        if !(1..=26).contains(&n) {
            return Err(bad("Expected 1 to 26"));
        }
        out.push(&[96 + n])?
    }
    Ok(out.bytes)
}
