use super::*;
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct YamlToJson {
    pretty: bool,
}

inventory::submit! {Registration::new::<YamlToJson>("yaml_to_json",910,Text,Text).with_metadata(info!("format","Convert one YAML document into JSON.",["格式"],"a: 1\n","text"))}
impl Operation for YamlToJson {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        yaml_to_json(data, max, self)
    }
}
simple_op!(
    JsonToYaml,
    "json_to_yaml",
    info!(
        "format",
        "Serialize JSON as YAML.",
        ["格式"],
        "{\"a\":1}",
        "text"
    ),
    920,
    Text,
    Text,
    json_to_yaml
);
simple_op!(
    ToMessagepack,
    "to_messagepack",
    info!(
        "format",
        "Serialize JSON to MessagePack.",
        ["格式"],
        "{\"a\":1}",
        "text"
    ),
    930,
    Text,
    Bytes,
    to_messagepack
);
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromMessagepack {
    pretty: bool,
}

inventory::submit! {Registration::new::<FromMessagepack>("from_messagepack",940,Bytes,Text).with_metadata(info!("format","Decode a MessagePack value to JSON.",["格式"],"81a16101","hex"))}
impl Operation for FromMessagepack {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        from_messagepack(data, max, self)
    }
}
simple_op!(
    CborEncode,
    "cbor_encode",
    info!(
        "format",
        "Serialize JSON to CBOR.",
        ["格式"],
        "{\"a\":1}",
        "text"
    ),
    950,
    Text,
    Bytes,
    cbor_encode
);
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CborDecode {
    pretty: bool,
}

inventory::submit! {Registration::new::<CborDecode>("cbor_decode",960,Bytes,Text).with_metadata(info!("format","Decode a CBOR value to JSON.",["格式"],"a1616101","hex"))}
impl Operation for CborDecode {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        cbor_decode(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct XmlBeautify {
    #[schemars(range(max = 16))]
    indent: usize,
}
impl Default for XmlBeautify {
    fn default() -> Self {
        Self { indent: 2 }
    }
}
inventory::submit! {Registration::new::<XmlBeautify>("xml_beautify",970,Text,Text).with_metadata(info!("format","Indent XML elements.",["格式"],"<a><b/></a>","text"))}
impl Operation for XmlBeautify {
    fn validate(&self) -> Result<()> {
        if self.indent <= 16 {
            Ok(())
        } else {
            Err(arg("Indent exceeds 16"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        xml_beautify(data, max, self)
    }
}
simple_op!(
    XmlMinify,
    "xml_minify",
    info!(
        "format",
        "Remove whitespace between XML elements.",
        ["格式"],
        "<a>\n  <b/>\n</a>",
        "text"
    ),
    980,
    Text,
    Text,
    xml_minify
);
simple_op!(
    JsonToTsv,
    "json_to_tsv",
    info!(
        "format",
        "Write JSON rows as tab-separated records.",
        ["格式"],
        "[[\"a\",\"b\"]]",
        "text"
    ),
    990,
    Text,
    Text,
    json_to_tsv
);
simple_op!(
    TsvToJson,
    "tsv_to_json",
    info!(
        "format",
        "Parse tab-separated rows into JSON.",
        ["格式"],
        "a\tb\n",
        "text"
    ),
    1000,
    Text,
    Text,
    tsv_to_json
);

use serde_json::Value;
fn json(d: &[u8]) -> Result<Value> {
    serde_json::from_slice(d).map_err(bad)
}
fn render(v: Value, m: usize, pretty: bool) -> Result<Vec<u8>> {
    let bytes = encode_json(&v, m)?;
    if pretty {
        formats::layout(bytes, m, true)
    } else {
        Ok(bytes)
    }
}
fn yaml_to_json(d: Vec<u8>, m: usize, a: &YamlToJson) -> Result<Vec<u8>> {
    render(serde_yaml_ng::from_slice(&d).map_err(bad)?, m, a.pretty)
}
fn json_to_yaml(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(serde_yaml_ng::to_string(&json(&d)?).map_err(bad)?, m)
}
fn to_messagepack(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(rmp_serde::to_vec_named(&json(&d)?).map_err(bad)?, m)
}
fn from_messagepack(d: Vec<u8>, m: usize, a: &FromMessagepack) -> Result<Vec<u8>> {
    let mut reader = d.as_slice();
    let v = rmp_serde::from_read(&mut reader).map_err(bad)?;
    if !reader.is_empty() {
        return Err(bad("Trailing MessagePack bytes"));
    }
    render(v, m, a.pretty)
}
fn cbor_encode(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut out = vec![];
    ciborium::into_writer(&json(&d)?, &mut out).map_err(bad)?;
    output(out, m)
}
fn cbor_decode(d: Vec<u8>, m: usize, a: &CborDecode) -> Result<Vec<u8>> {
    let mut reader = d.as_slice();
    let v = ciborium::from_reader(&mut reader).map_err(bad)?;
    if !reader.is_empty() {
        return Err(bad("Trailing CBOR bytes"));
    }
    render(v, m, a.pretty)
}
fn xml(d: Vec<u8>, m: usize, indent: Option<usize>) -> Result<Vec<u8>> {
    use quick_xml::{Reader, Writer, events::Event};
    let mut reader = Reader::from_str(utf8(&d)?);
    let buffer = Buffer::new(m);
    let mut writer = if let Some(n) = indent {
        Writer::new_with_indent(buffer, b' ', n)
    } else {
        Writer::new(buffer)
    };
    let (mut depth, mut roots) = (0usize, 0);
    loop {
        let event = reader.read_event().map_err(bad)?;
        match &event {
            Event::Eof => break,
            Event::Start(t) | Event::Empty(t) => {
                for a in t.attributes() {
                    a.map_err(bad)?;
                }
                if depth == 0 {
                    roots += 1
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                    if depth > 256 {
                        return Err(limit("XML depth", 256));
                    }
                }
            }
            Event::End(_) => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| bad("Unexpected closing tag"))?
            }
            Event::Text(t) if t.iter().all(u8::is_ascii_whitespace) => continue,
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_) if depth == 0 => {
                return Err(bad("Text outside root"));
            }
            Event::DocType(_) => return Err(bad("DTD unsupported")),
            _ => (),
        }
        writer.write_event(event).map_err(|_| limit("output", m))?;
    }
    if depth != 0 || roots != 1 {
        return Err(bad("Expected one complete XML document"));
    }
    Ok(writer.into_inner().bytes)
}
fn xml_minify(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    xml(d, m, None)
}
fn xml_beautify(d: Vec<u8>, m: usize, a: &XmlBeautify) -> Result<Vec<u8>> {
    xml(d, m, Some(a.indent))
}
fn tsv_to_json(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    formats::read_table(d, m, b'\t')
}
fn json_to_tsv(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    formats::write_table(d, m, b'\t', csv::Terminator::Any(b'\n'))
}
