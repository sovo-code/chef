use super::*;
simple_op!(
    RemoveDiacritics,
    "remove_diacritics",
    info!(
        "text",
        "Remove combining marks after canonical decomposition.",
        ["文本"],
        "café",
        "text"
    ),
    1820,
    Text,
    Text,
    remove_diacritics
);
simple_op!(
    ConvertToNatoAlphabet,
    "convert_to_nato_alphabet",
    info!(
        "text",
        "Spell letters and digits with the NATO alphabet.",
        ["文本"],
        "AB",
        "text"
    ),
    1830,
    Text,
    Text,
    convert_to_nato_alphabet
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertLeetSpeak {
    direction: Direction,
}
impl Default for ConvertLeetSpeak {
    fn default() -> Self {
        Self {
            direction: Direction::To,
        }
    }
}
inventory::submit! {Registration::new::<ConvertLeetSpeak>("convert_leet_speak",1840,Text,Text).with_metadata(info!("text","Convert common letter and digit substitutions.",["文本"],"test","text"))}
impl Operation for ConvertLeetSpeak {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_leet_speak(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct EscapeSmartCharacters {
    unmappable: Unmappable,
}
impl Default for EscapeSmartCharacters {
    fn default() -> Self {
        Self {
            unmappable: Unmappable::Include,
        }
    }
}
inventory::submit! {Registration::new::<EscapeSmartCharacters>("escape_smart_characters",1850,Text,Text).with_metadata(info!("text","Replace typographic quotes and dashes.",["文本"],"“Hi”—ok","text"))}
impl Operation for EscapeSmartCharacters {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        escape_smart_characters(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CartesianProduct {
    #[schemars(length(min = 1))]
    sample_delimiter: String,
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for CartesianProduct {
    fn default() -> Self {
        Self {
            sample_delimiter: "\\n\\n".into(),
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<CartesianProduct>("cartesian_product",1860,Text,Text).with_metadata(info!("text","List ordered tuples of delimited sets.",["文本"],"a\n\n1","text"))}
impl Operation for CartesianProduct {
    fn validate(&self) -> Result<()> {
        delims(&self.sample_delimiter, &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        cartesian_product(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct PowerSet {
    #[schemars(length(min = 1))]
    item_delimiter: String,
}
impl Default for PowerSet {
    fn default() -> Self {
        Self {
            item_delimiter: ",".into(),
        }
    }
}
inventory::submit! {Registration::new::<PowerSet>("power_set",1870,Text,Text).with_metadata(info!("text","List nonempty subsets of a delimited set.",["文本"],"a","text"))}
impl Operation for PowerSet {
    fn validate(&self) -> Result<()> {
        delims("default", &self.item_delimiter)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        power_set(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct StripHtmlTags {
    remove_indentation: bool,
    remove_breaks: bool,
}
impl Default for StripHtmlTags {
    fn default() -> Self {
        Self {
            remove_indentation: true,
            remove_breaks: true,
        }
    }
}
inventory::submit! {Registration::new::<StripHtmlTags>("strip_html_tags",1880,Text,Text).with_metadata(info!("text","Strip markup and optionally tidy whitespace.",["文本"],"<b>Hi</b>","text"))}
impl Operation for StripHtmlTags {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        strip_html_tags(data, max, self)
    }
}
simple_op!(
    HtmlToText,
    "html_to_text",
    info!(
        "text",
        "Extract readable HTML text, omitting scripts and styles.",
        ["文本"],
        "<p>Hi &amp; bye</p>",
        "text"
    ),
    1890,
    Text,
    Text,
    html_to_text
);
simple_op!(
    ToCaseInsensitiveRegex,
    "to_case_insensitive_regex",
    info!(
        "text",
        "Expand literal ASCII letters into case pairs.",
        ["文本"],
        "aB",
        "text"
    ),
    1900,
    Text,
    Text,
    to_case_insensitive_regex
);
simple_op!(
    FromCaseInsensitiveRegex,
    "from_case_insensitive_regex",
    info!(
        "text",
        "Fold simple ASCII case pairs into letters.",
        ["文本"],
        "[aA][bB]",
        "text"
    ),
    1910,
    Text,
    Text,
    from_case_insensitive_regex
);
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ExpandAlphabetRange {
    delimiter: String,
}

inventory::submit! {Registration::new::<ExpandAlphabetRange>("expand_alphabet_range",1920,Text,Text).with_metadata(info!("text","Expand ascending character ranges.",["文本"],"a-c0-2","text"))}
impl Operation for ExpandAlphabetRange {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        expand_alphabet_range(data, max, self)
    }
}
simple_op!(
    GetAllCasings,
    "get_all_casings",
    info!(
        "text",
        "List case permutations for short inputs.",
        ["文本"],
        "ab",
        "text"
    ),
    1930,
    Text,
    Text,
    get_all_casings
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct UnicodeTextFormat {
    underline: bool,
    strikethrough: bool,
}
inventory::submit! {Registration::new::<UnicodeTextFormat>("unicode_text_format",1940,Text,Text).with_metadata(info!("text","Apply combining underline or strikethrough.",["文本"],"Hi","text"))}
impl Operation for UnicodeTextFormat {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        unicode_text_format(data, max, self)
    }
}

use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};
fn remove_diacritics(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(
        utf8(&d)?
            .nfd()
            .filter(|&c| !is_combining_mark(c))
            .collect::<String>(),
        m,
    )
}
fn convert_to_nato_alphabet(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    const TABLE: [&str; 36] = [
        "Alfa", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Golf", "Hotel", "India",
        "Juliett", "Kilo", "Lima", "Mike", "November", "Oscar", "Papa", "Quebec", "Romeo",
        "Sierra", "Tango", "Uniform", "Victor", "Whiskey", "X-ray", "Yankee", "Zulu", "Zero",
        "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine",
    ];
    utf8(&d)?;
    let mut out = Buffer::new(m);
    for b in d {
        let word = match b.to_ascii_uppercase() {
            v @ b'A'..=b'Z' => TABLE[(v - 65) as usize],
            v @ b'0'..=b'9' => TABLE[(v - 48 + 26) as usize],
            b'.' => "Decimal",
            b'/' => "Slash",
            b',' => "Comma",
            _ => {
                out.push(&[b])?;
                continue;
            }
        };
        out.push(word.as_bytes())?;
        out.push(b" ")?
    }
    Ok(out.bytes)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Direction {
    #[serde(rename = "To Leet Speak")]
    To,
    #[serde(rename = "From Leet Speak")]
    From,
}
fn convert_leet_speak(mut d: Vec<u8>, m: usize, a: &ConvertLeetSpeak) -> Result<Vec<u8>> {
    utf8(&d)?;
    let (src, dest) = match a.direction {
        Direction::To => (b"abegiost", b"48361057"),
        Direction::From => (b"48361057", b"abegiost"),
    };
    for ch in &mut d {
        if let Some(i) = src.iter().position(|v| *v == ch.to_ascii_lowercase()) {
            *ch = dest[i]
        }
    }
    output(d, m)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Unmappable {
    Include,
    Remove,
    #[serde(rename = "Replace with '.'")]
    Replace,
}
fn escape_smart_characters(d: Vec<u8>, m: usize, a: &EscapeSmartCharacters) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        let v = match c {
            '‘' | '’' | '‚' | '′' => '\'',
            '“' | '”' | '„' | '″' => '"',
            '–' | '—' | '−' | '‑' => '-',
            '\u{a0}' | ' ' => ' ',
            '…' => {
                out.push(b"...")?;
                continue;
            }
            c if c.is_ascii() => c,
            _ => match a.unmappable {
                Unmappable::Include => c,
                Unmappable::Remove => continue,
                Unmappable::Replace => '.',
            },
        };
        out.push(v.encode_utf8(&mut [0; 4]).as_bytes())?
    }
    Ok(out.bytes)
}
fn delims(s: &str, t: &str) -> Result<()> {
    if s.is_empty() || t.is_empty() {
        Err(arg("Missing separator"))
    } else {
        Ok(())
    }
}
fn unescape(s: &str) -> String {
    s.replace("\\n", "\n")
        .replace("\\t", "\t")
        .replace("\\r", "\r")
}
fn cartesian_product(d: Vec<u8>, m: usize, a: &CartesianProduct) -> Result<Vec<u8>> {
    let item = unescape(&a.item_delimiter);
    let mut sets = vec![];
    let mut count = 1usize;
    for part in utf8(&d)?.split(&unescape(&a.sample_delimiter)) {
        if sets.len() >= 32 {
            return Err(limit("sets", 32));
        }
        let values: Vec<_> = part.split(&item).take(100001).collect();
        count = count.saturating_mul(values.len());
        if count > 100000 {
            return Err(limit("tuples", 100000));
        }
        sets.push(values)
    }
    if sets.len() < 2 {
        return Err(bad("Expected two or more sets"));
    }
    let mut positions = vec![0; sets.len()];
    let mut out = Buffer::new(m);
    for i in 0..count {
        if i != 0 {
            out.push(b"\n")?
        }
        out.push(b"(")?;
        for (j, set) in sets.iter().enumerate() {
            if j != 0 {
                out.push(b",")?
            }
            out.push(set[positions[j]].as_bytes())?
        }
        out.push(b")")?;
        for j in (0..sets.len()).rev() {
            positions[j] += 1;
            if positions[j] < sets[j].len() {
                break;
            }
            positions[j] = 0
        }
    }
    Ok(out.bytes)
}
fn power_set(d: Vec<u8>, m: usize, a: &PowerSet) -> Result<Vec<u8>> {
    let sep = unescape(&a.item_delimiter);
    let v: Vec<_> = utf8(&d)?
        .split(&sep)
        .filter(|x| !x.is_empty())
        .take(17)
        .collect();
    if v.len() > 16 {
        return Err(limit("power set items", 16));
    }
    let mut rows = vec![];
    let mut size = 0usize;
    for mask in 1..1usize << v.len() {
        let values = v
            .iter()
            .enumerate()
            .filter_map(|(i, &x)| (mask & (1 << i) != 0).then_some(x))
            .collect::<Vec<_>>();
        size = check(
            m,
            size.saturating_add(
                values.iter().map(|s| s.len()).sum::<usize>() + sep.len() * (values.len() - 1) + 1,
            ),
        )?;
        rows.push(values.join(&sep))
    }
    rows.sort_by_key(String::len);
    let mut out = Buffer::new(m);
    for row in rows {
        out.push(row.as_bytes())?;
        out.push(b"\n")?
    }
    Ok(out.bytes)
}
fn html(d: &[u8], m: usize, readable: bool) -> Result<Vec<u8>> {
    use scraper::{Html, Node};
    if d.len() > 4 * 1024 * 1024 {
        return Err(limit("HTML input", 4 * 1024 * 1024));
    }
    let doc = Html::parse_fragment(utf8(d)?);
    let mut out = Buffer::new(m);
    let mut pending = false;
    for node in doc.tree.nodes() {
        if let Node::Text(txt) = node.value() {
            if readable
                && node.ancestors().any(|p| {
                    p.value().as_element().is_some_and(|e| {
                        matches!(e.name(), "script" | "style" | "template" | "head")
                    })
                })
            {
                continue;
            }
            if pending && !out.bytes.is_empty() {
                out.push(b"\n")?
            }
            pending = false;
            out.push(txt.as_bytes())?
        } else if readable
            && node.value().as_element().is_some_and(|e| {
                matches!(
                    e.name(),
                    "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3"
                )
            })
        {
            pending = true
        }
    }
    Ok(out.bytes)
}
fn strip_html_tags(d: Vec<u8>, m: usize, a: &StripHtmlTags) -> Result<Vec<u8>> {
    let v = html(&d, d.len().saturating_mul(3), false)?;
    join(
        utf8(&v)?
            .split('\n')
            .map(|s| {
                if a.remove_indentation {
                    s.trim_start()
                } else {
                    s
                }
            })
            .filter(|s| !a.remove_breaks || !s.is_empty()),
        "\n",
        m,
    )
}
fn html_to_text(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    html(&d, m, true)
}
fn to_case_insensitive_regex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    utf8(&d)?;
    let mut out = Buffer::new(m);
    let (mut escaped, mut class) = (false, false);
    for c in d {
        if !escaped && c == b'[' {
            class = true
        }
        if !escaped && c == b']' {
            class = false
        }
        if !escaped && !class && c.is_ascii_alphabetic() {
            out.push(&[b'[', c.to_ascii_lowercase(), c.to_ascii_uppercase(), b']'])?
        } else {
            out.push(&[c])?
        }
        escaped = c == b'\\' && !escaped
    }
    Ok(out.bytes)
}
fn from_case_insensitive_regex(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    utf8(&d)?;
    let mut out = Buffer::new(m);
    let mut s = d.as_slice();
    while !s.is_empty() {
        if s.len() >= 4
            && s[0] == b'['
            && s[3] == b']'
            && s[1].is_ascii_alphabetic()
            && s[1].eq_ignore_ascii_case(&s[2])
        {
            out.push(&s[1..2])?;
            s = &s[4..]
        } else {
            out.push(&s[..1])?;
            s = &s[1..]
        }
    }
    Ok(out.bytes)
}
fn expand_alphabet_range(d: Vec<u8>, m: usize, a: &ExpandAlphabetRange) -> Result<Vec<u8>> {
    let mut chars = utf8(&d)?.chars().peekable();
    let mut out = Buffer::new(m);
    while let Some(c) = chars.next() {
        let mut end = c;
        if chars.peek() == Some(&'-') && chars.clone().nth(1).is_some() {
            chars.next();
            end = chars.next().unwrap();
            if end < c {
                return Err(bad("Descending range"));
            }
        }
        for v in c..=end {
            if !out.bytes.is_empty() {
                out.push(a.delimiter.as_bytes())?
            }
            out.push(v.encode_utf8(&mut [0; 4]).as_bytes())?
        }
    }
    Ok(out.bytes)
}
fn get_all_casings(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let chars: Vec<_> = utf8(&d)?.chars().take(17).collect();
    if chars.len() > 16 {
        return Err(limit("case positions", 16));
    }
    let mut out = Buffer::new(m);
    for mask in 0..1usize << chars.len() {
        for (i, c) in chars.iter().enumerate() {
            if mask & (1 << i) == 0 {
                write!(out, "{}", c.to_lowercase())
            } else {
                write!(out, "{}", c.to_uppercase())
            }
            .map_err(|_| limit("output", m))?
        }
        out.push(b"\n")?
    }
    Ok(out.bytes)
}
fn unicode_text_format(d: Vec<u8>, m: usize, a: &UnicodeTextFormat) -> Result<Vec<u8>> {
    let mut out = Buffer::new(m);
    for c in utf8(&d)?.chars() {
        out.push(c.encode_utf8(&mut [0; 4]).as_bytes())?;
        if a.underline {
            out.push("\u{332}".as_bytes())?
        }
        if a.strikethrough {
            out.push("\u{336}".as_bytes())?
        }
    }
    Ok(out.bytes)
}
