use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToHexdump {
    #[schemars(range(min = 1, max = 256))]
    width: usize,
    uppercase: bool,
    include_final_length: bool,
    unix_format: bool,
}
impl Default for ToHexdump {
    fn default() -> Self {
        Self {
            width: 16,
            uppercase: false,
            include_final_length: false,
            unix_format: false,
        }
    }
}
inventory::submit! {Registration::new::<ToHexdump>("to_hexdump",1400,Bytes,Text).with_metadata(info!("encoding","Render offsets, byte values and a text column.",["转储"],"Hi","text"))}
impl Operation for ToHexdump {
    fn validate(&self) -> Result<()> {
        if (1..=256).contains(&self.width) {
            Ok(())
        } else {
            Err(arg("Expected width 1..256"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        to_hexdump(data, max, self)
    }
}
simple_op!(
    FromHexdump,
    "from_hexdump",
    info!(
        "encoding",
        "Read offset-prefixed hexadecimal rows.",
        ["转储"],
        "00000000  48 69  |Hi|",
        "text"
    ),
    1410,
    Text,
    Bytes,
    from_hexdump
);
simple_op!(
    ToQuotedPrintable,
    "to_quoted_printable",
    info!(
        "encoding",
        "Encode a quoted-printable MIME body.",
        ["邮件"],
        "a=b",
        "text"
    ),
    1420,
    Bytes,
    Text,
    to_quoted_printable
);
simple_op!(
    FromQuotedPrintable,
    "from_quoted_printable",
    info!(
        "encoding",
        "Read a quoted-printable MIME body.",
        ["邮件"],
        "a=3Db",
        "text"
    ),
    1430,
    Text,
    Bytes,
    from_quoted_printable
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct TakeNthBytes {
    #[schemars(range(min = 1))]
    every: usize,
    start: usize,
    per_line: bool,
}
impl Default for TakeNthBytes {
    fn default() -> Self {
        Self {
            every: 4,
            start: 0,
            per_line: false,
        }
    }
}
inventory::submit! {Registration::new::<TakeNthBytes>("take_nth_bytes",1440,Bytes,Bytes).with_metadata(info!("binary","Keep every nth byte from an offset.",["采样"],"abcdef","text"))}
impl Operation for TakeNthBytes {
    fn validate(&self) -> Result<()> {
        if self.every > 0 {
            Ok(())
        } else {
            Err(arg("Expected a positive stride"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        take_nth_bytes(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DropNthBytes {
    #[schemars(range(min = 1))]
    every: usize,
    start: usize,
    per_line: bool,
}
impl Default for DropNthBytes {
    fn default() -> Self {
        Self {
            every: 4,
            start: 0,
            per_line: false,
        }
    }
}
inventory::submit! {Registration::new::<DropNthBytes>("drop_nth_bytes",1450,Bytes,Bytes).with_metadata(info!("binary","Discard every nth byte from an offset.",["采样"],"abcdef","text"))}
impl Operation for DropNthBytes {
    fn validate(&self) -> Result<()> {
        if self.every > 0 {
            Ok(())
        } else {
            Err(arg("Expected a positive stride"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        drop_nth_bytes(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct BitShiftLeft {
    #[schemars(range(max = 8))]
    bits: u32,
}
impl Default for BitShiftLeft {
    fn default() -> Self {
        Self { bits: 1 }
    }
}
inventory::submit! {Registration::new::<BitShiftLeft>("bit_shift_left",1520,Bytes,Bytes).with_metadata(info!("binary","Shift each byte toward its high bit.",["左移"],"A","text"))}
impl Operation for BitShiftLeft {
    fn validate(&self) -> Result<()> {
        if self.bits <= 8 {
            Ok(())
        } else {
            Err(arg("Expected 0..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        bit_shift_left(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct BitShiftRight {
    #[schemars(range(max = 8))]
    bits: u32,
}
impl Default for BitShiftRight {
    fn default() -> Self {
        Self { bits: 1 }
    }
}
inventory::submit! {Registration::new::<BitShiftRight>("bit_shift_right",1530,Bytes,Bytes).with_metadata(info!("binary","Shift each byte toward its low bit.",["右移"],"B","text"))}
impl Operation for BitShiftRight {
    fn validate(&self) -> Result<()> {
        if self.bits <= 8 {
            Ok(())
        } else {
            Err(arg("Expected 0..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        bit_shift_right(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RotateLeft {
    #[schemars(range(max = 8))]
    bits: u32,
}
impl Default for RotateLeft {
    fn default() -> Self {
        Self { bits: 1 }
    }
}
inventory::submit! {Registration::new::<RotateLeft>("rotate_left",1540,Bytes,Bytes).with_metadata(info!("binary","Rotate each byte left by a bit count.",["循环左移"],"A","text"))}
impl Operation for RotateLeft {
    fn validate(&self) -> Result<()> {
        if self.bits <= 8 {
            Ok(())
        } else {
            Err(arg("Expected 0..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        rotate_left(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RotateRight {
    #[schemars(range(max = 8))]
    bits: u32,
}
impl Default for RotateRight {
    fn default() -> Self {
        Self { bits: 1 }
    }
}
inventory::submit! {Registration::new::<RotateRight>("rotate_right",1550,Bytes,Bytes).with_metadata(info!("binary","Rotate each byte right by a bit count.",["循环右移"],"A","text"))}
impl Operation for RotateRight {
    fn validate(&self) -> Result<()> {
        if self.bits <= 8 {
            Ok(())
        } else {
            Err(arg("Expected 0..8 bits"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        rotate_right(data, max, self)
    }
}
fn to_hexdump(d: Vec<u8>, m: usize, a: &ToHexdump) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for (i, row) in d.chunks(a.width).enumerate() {
        if i > 0 {
            out.push(b"\n")?
        }
        let mut prefix = format!("{:08x}  ", i * a.width);
        for b in row {
            prefix.push_str(&format!("{b:02x} "))
        }
        if a.uppercase {
            prefix.make_ascii_uppercase()
        }
        out.push(prefix.as_bytes())?;
        out.push(&vec![b' '; 3 * (a.width - row.len())])?;
        out.push(b" |")?;
        for &byte in row {
            let c = if (32..=126).contains(&byte) {
                byte
            } else if !a.unix_format && byte >= 160 {
                out.push(char::from(byte).encode_utf8(&mut [0; 4]).as_bytes())?;
                continue;
            } else {
                b'.'
            };
            out.push(&[c])?
        }
        out.push(b"|")?
    }
    if a.include_final_length && !d.is_empty() {
        out.push(format!("\n{:08x}", d.len()).as_bytes())?
    }
    Ok(out.bytes)
}
fn from_hexdump(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut ended = false;
    for line in utf8(&d)?.lines().filter(|s| !s.trim().is_empty()) {
        if ended {
            return Err(bad("Unexpected row after length"));
        }
        let mut tokens = line.split('|').next().unwrap().split_ascii_whitespace();
        let addr = tokens
            .next()
            .ok_or_else(|| bad("Missing offset"))?
            .trim_end_matches(':');
        if addr.len() != 8 || usize::from_str_radix(addr, 16).map_err(bad)? != out.bytes.len() {
            return Err(bad("Invalid dump offset"));
        }
        let start = out.bytes.len();
        for token in tokens {
            if token.len() != 2 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(bad("Expected two hex digits"));
            }
            out.push(&[u8::from_str_radix(token, 16).map_err(bad)?])?
        }
        ended = start == out.bytes.len()
    }
    Ok(out.bytes)
}
fn to_quoted_printable(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut col = 0;
    let mut i = 0;
    while i < d.len() {
        if d[i..].starts_with(b"\r\n") {
            out.push(b"\r\n")?;
            i += 2;
            col = 0;
            continue;
        }
        let c = d[i];
        i += 1;
        let plain = matches!(c,33..=60|62..=126)
            || matches!(c, b' ' | b'\t') && i < d.len() && !d[i..].starts_with(b"\r\n");
        let n = if plain { 1 } else { 3 };
        if col + n > 75 {
            out.push(b"=\r\n")?;
            col = 0
        }
        if plain {
            out.push(&[c])?
        } else {
            out.push(format!("={c:02X}").as_bytes())?
        }
        col += n
    }
    Ok(out.bytes)
}
fn from_quoted_printable(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut i = 0;
    while i < d.len() {
        if d[i] != b'=' {
            out.push(&d[i..i + 1])?;
            i += 1;
            continue;
        }
        if d[i..].starts_with(b"=\r\n") {
            i += 3;
            continue;
        }
        if d[i..].starts_with(b"=\n") {
            i += 2;
            continue;
        }
        let pair = d
            .get(i + 1..i + 3)
            .ok_or_else(|| bad("Incomplete MIME escape"))?;
        out.push(&hex::decode(pair).map_err(bad)?)?;
        i += 3
    }
    Ok(out.bytes)
}
fn sample(
    d: &[u8],
    m: usize,
    every: usize,
    start: usize,
    lines: bool,
    take: bool,
) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    let mut index = 0;
    for &c in d {
        if lines && c == b'\n' {
            out.push(b"\n")?;
            index = 0;
            continue;
        }
        let selected = index >= start && (index - start).is_multiple_of(every);
        if selected == take {
            out.push(&[c])?
        }
        index += 1;
    }
    Ok(out.bytes)
}
fn take_nth_bytes(d: Vec<u8>, m: usize, a: &TakeNthBytes) -> Result<Vec<u8>> {
    sample(&d, m, a.every, a.start, a.per_line, true)
}
fn drop_nth_bytes(d: Vec<u8>, m: usize, a: &DropNthBytes) -> Result<Vec<u8>> {
    sample(&d, m, a.every, a.start, a.per_line, false)
}
fn bit_shift_left(mut d: Vec<u8>, m: usize, a: &BitShiftLeft) -> Result<Vec<u8>> {
    for b in &mut d {
        *b = b.checked_shl(a.bits).unwrap_or(0)
    }
    output(d, m)
}
fn bit_shift_right(mut d: Vec<u8>, m: usize, a: &BitShiftRight) -> Result<Vec<u8>> {
    for b in &mut d {
        *b = b.checked_shr(a.bits).unwrap_or(0)
    }
    output(d, m)
}
fn rotate_left(mut d: Vec<u8>, m: usize, a: &RotateLeft) -> Result<Vec<u8>> {
    for b in &mut d {
        *b = b.rotate_left(a.bits)
    }
    output(d, m)
}
fn rotate_right(mut d: Vec<u8>, m: usize, a: &RotateRight) -> Result<Vec<u8>> {
    for b in &mut d {
        *b = b.rotate_right(a.bits)
    }
    output(d, m)
}
