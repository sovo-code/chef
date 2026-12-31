use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct NormaliseUnicode {
    form: Normalization,
}
impl Default for NormaliseUnicode {
    fn default() -> Self {
        Self {
            form: Normalization::NFC,
        }
    }
}
inventory::submit! {Registration::new::<NormaliseUnicode>("normalise_unicode",430,Text,Text).with_metadata(info!("text","Normalize Unicode to NFC, NFD, NFKC or NFKD.",["规范化"],"é","text"))}
impl Operation for NormaliseUnicode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        normalise_unicode(data, max, self)
    }
}
simple_op!(
    EscapeString,
    "escape_string",
    info!(
        "text",
        "Quote text as a JSON string literal.",
        ["转义"],
        "a\nb",
        "text"
    ),
    440,
    Text,
    Text,
    escape_string
);
simple_op!(
    UnescapeString,
    "unescape_string",
    info!(
        "text",
        "Read a complete JSON string literal.",
        ["转义"],
        "\"a\\nb\"",
        "text"
    ),
    450,
    Text,
    Text,
    unescape_string
);
simple_op!(
    RemoveWhitespace,
    "remove_whitespace",
    info!(
        "text",
        "Remove all Unicode whitespace.",
        ["空白"],
        " A \tB\n",
        "text"
    ),
    460,
    Text,
    Text,
    remove_whitespace
);
simple_op!(
    RemoveNullBytes,
    "remove_null_bytes",
    info!(
        "text",
        "Remove zero bytes from arbitrary binary data.",
        ["空字节"],
        "ABC",
        "text"
    ),
    470,
    Bytes,
    Bytes,
    remove_null_bytes
);
simple_op!(
    SwapCase,
    "swap_case",
    info!(
        "text",
        "Toggle uppercase and lowercase letters.",
        ["大小写"],
        "AbC",
        "text"
    ),
    480,
    Text,
    Text,
    swap_case
);
simple_op!(
    AddLineNumbers,
    "add_line_numbers",
    info!(
        "text",
        "Prefix lines with one-based line numbers.",
        ["行号"],
        "a\nb",
        "text"
    ),
    490,
    Text,
    Text,
    add_line_numbers
);
simple_op!(
    RemoveLineNumbers,
    "remove_line_numbers",
    info!(
        "text",
        "Strip leading decimal line numbers followed by a colon and space.",
        ["行号"],
        "1: a\n2: b",
        "text"
    ),
    500,
    Text,
    Text,
    remove_line_numbers
);
simple_op!(
    Sort,
    "sort",
    info!(
        "text",
        "Sort lines by Unicode code point order.",
        ["排序"],
        "b\na",
        "text"
    ),
    510,
    Text,
    Text,
    sort
);
simple_op!(
    Unique,
    "unique",
    info!(
        "text",
        "Keep the first occurrence of each line.",
        ["去重"],
        "b\na\nb",
        "text"
    ),
    520,
    Text,
    Text,
    unique
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Head {
    count: usize,
}
impl Default for Head {
    fn default() -> Self {
        Self { count: 10 }
    }
}
inventory::submit! {Registration::new::<Head>("head",530,Text,Text).with_metadata(info!("text","Keep the first N lines.",["前几行"],"a\nb","text"))}
impl Operation for Head {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        head(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Tail {
    count: usize,
}
impl Default for Tail {
    fn default() -> Self {
        Self { count: 10 }
    }
}
inventory::submit! {Registration::new::<Tail>("tail",540,Text,Text).with_metadata(info!("text","Keep the last N lines.",["后几行"],"a\nb","text"))}
impl Operation for Tail {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        tail(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct DropBytes {
    count: usize,
}
impl Default for DropBytes {
    fn default() -> Self {
        Self { count: 1 }
    }
}
inventory::submit! {Registration::new::<DropBytes>("drop_bytes",550,Bytes,Bytes).with_metadata(info!("binary","Skip the first N bytes.",["跳过"],"abc","text"))}
impl Operation for DropBytes {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        drop_bytes(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct TakeBytes {
    count: usize,
}
impl Default for TakeBytes {
    fn default() -> Self {
        Self { count: 1 }
    }
}
inventory::submit! {Registration::new::<TakeBytes>("take_bytes",560,Bytes,Bytes).with_metadata(info!("binary","Keep the first N bytes.",["截取"],"abc","text"))}
impl Operation for TakeBytes {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        take_bytes(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SwapEndianness {
    #[schemars(range(min = 1))]
    width: usize,
}
impl Default for SwapEndianness {
    fn default() -> Self {
        Self { width: 2 }
    }
}
inventory::submit! {Registration::new::<SwapEndianness>("swap_endianness",570,Bytes,Bytes).with_metadata(info!("binary","Reverse bytes within each complete word.",["字节序"],"ABCD","text"))}
impl Operation for SwapEndianness {
    fn validate(&self) -> Result<()> {
        positive(self.width)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        swap_endianness(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CountOccurrences {
    #[schemars(length(min = 1))]
    needle: String,
}
impl Default for CountOccurrences {
    fn default() -> Self {
        Self { needle: " ".into() }
    }
}
inventory::submit! {Registration::new::<CountOccurrences>("count_occurrences",580,Text,Text).with_metadata(info!("text","Count non-overlapping literal matches.",["计数"],"one two three","text"))}
impl Operation for CountOccurrences {
    fn validate(&self) -> Result<()> {
        nonempty(&self.needle)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        count_occurrences(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FindReplace {
    #[schemars(length(min = 1))]
    find: String,
    replacement: String,
}
impl Default for FindReplace {
    fn default() -> Self {
        Self {
            find: " ".into(),
            replacement: "_".into(),
        }
    }
}
inventory::submit! {Registration::new::<FindReplace>("find_replace",590,Text,Text).with_metadata(info!("text","Replace every literal occurrence in UTF-8 text.",["替换"],"a b","text"))}
impl Operation for FindReplace {
    fn validate(&self) -> Result<()> {
        nonempty(&self.find)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        find_replace(data, max, self)
    }
}

use unicode_normalization::UnicodeNormalization;
#[derive(Serialize, Deserialize, JsonSchema)]
#[allow(clippy::upper_case_acronyms)]
enum Normalization {
    NFC,
    NFD,
    NFKC,
    NFKD,
}
fn normalise_unicode(d: Vec<u8>, m: usize, a: &NormaliseUnicode) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    fn collect(chars: impl Iterator<Item = char>, m: usize) -> Result<Vec<u8>> {
        let mut b = Buffer::new(m);
        for c in chars {
            b.push(c.encode_utf8(&mut [0; 4]).as_bytes())?
        }
        Ok(b.bytes)
    }
    match a.form {
        Normalization::NFC => collect(s.nfc(), m),
        Normalization::NFD => collect(s.nfd(), m),
        Normalization::NFKC => collect(s.nfkc(), m),
        Normalization::NFKD => collect(s.nfkd(), m),
    }
}
fn escape_string(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    encode_json(&utf8(&d)?, m)
}
fn unescape_string(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(serde_json::from_slice::<String>(&d).map_err(bad)?, m)
}
fn remove_whitespace(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    join(utf8(&d)?.split_whitespace(), "", m)
}
fn remove_null_bytes(mut d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    d.retain(|&x| x != 0);
    output(d, m)
}
fn swap_case(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        if c.is_uppercase() {
            write!(out, "{}", c.to_lowercase())
        } else {
            write!(out, "{}", c.to_uppercase())
        }
        .map_err(|_| limit("output", m))?
    }
    Ok(out.bytes)
}
fn add_line_numbers(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    join(
        utf8(&d)?
            .split('\n')
            .enumerate()
            .map(|(i, s)| format!("{}: {s}", i + 1)),
        "\n",
        m,
    )
}
fn remove_line_numbers(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    join(
        utf8(&d)?.split('\n').map(|s| {
            s.split_once(": ")
                .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                .map_or(s, |(_, tail)| tail)
        }),
        "\n",
        m,
    )
}
fn sort(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut lines: Vec<_> = utf8(&d)?.split('\n').collect();
    lines.sort_unstable();
    join(lines, "\n", m)
}
fn unique(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut seen = std::collections::HashSet::new();
    join(utf8(&d)?.split('\n').filter(|s| seen.insert(*s)), "\n", m)
}
fn head(d: Vec<u8>, m: usize, a: &Head) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    let end = s
        .split_inclusive('\n')
        .take(a.count)
        .map(str::len)
        .sum::<usize>();
    let prefix = &s[..end];
    let result = if s.ends_with('\n') {
        prefix
    } else {
        prefix
            .strip_suffix("\r\n")
            .or_else(|| prefix.strip_suffix('\n'))
            .unwrap_or(prefix)
    };
    output(result, m)
}
fn tail(d: Vec<u8>, m: usize, a: &Tail) -> Result<Vec<u8>> {
    let s = utf8(&d)?;
    let n = s.split_inclusive('\n').count();
    join(
        s.split_inclusive('\n').skip(n.saturating_sub(a.count)),
        "",
        m,
    )
}
fn drop_bytes(mut d: Vec<u8>, m: usize, a: &DropBytes) -> Result<Vec<u8>> {
    d.drain(..a.count.min(d.len()));
    output(d, m)
}
fn take_bytes(mut d: Vec<u8>, m: usize, a: &TakeBytes) -> Result<Vec<u8>> {
    d.truncate(a.count);
    output(d, m)
}
fn positive(n: usize) -> Result<()> {
    if n == 0 {
        Err(arg("Expected positive width"))
    } else {
        Ok(())
    }
}
fn swap_endianness(mut d: Vec<u8>, m: usize, a: &SwapEndianness) -> Result<Vec<u8>> {
    if !d.len().is_multiple_of(a.width) {
        return Err(bad("Incomplete word"));
    }
    for word in d.chunks_mut(a.width) {
        word.reverse()
    }
    output(d, m)
}
fn nonempty(s: &str) -> Result<()> {
    if s.is_empty() {
        Err(arg("Expected nonempty string"))
    } else {
        Ok(())
    }
}
fn count_occurrences(d: Vec<u8>, m: usize, a: &CountOccurrences) -> Result<Vec<u8>> {
    output(utf8(&d)?.matches(&a.needle).count().to_string(), m)
}
fn find_replace(d: Vec<u8>, m: usize, a: &FindReplace) -> Result<Vec<u8>> {
    join(utf8(&d)?.split(&a.find), &a.replacement, m)
}
