use super::*;
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct JsonPointer {
    pointer: String,
}
inventory::submit! {Registration::new::<JsonPointer>("json_pointer",770,Text,Text).with_metadata(info!("format","Select a JSON value using an RFC 6901 pointer.",["取值"],"{\"a\":1}","text"))}
impl Operation for JsonPointer {
    fn validate(&self) -> Result<()> {
        pointer_syntax(&self.pointer)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        json_pointer(data, max, self)
    }
}
simple_op!(
    JsonToJsonl,
    "json_to_jsonl",
    info!(
        "format",
        "Convert an array to newline-delimited JSON records.",
        ["批处理"],
        "[1,{\"x\":2}]",
        "text"
    ),
    780,
    Text,
    Text,
    json_to_jsonl
);
simple_op!(
    JsonlToJson,
    "jsonl_to_json",
    info!(
        "format",
        "Collect JSON lines into one JSON array.",
        ["批处理"],
        "1\n{\"x\":2}",
        "text"
    ),
    790,
    Text,
    Text,
    jsonl_to_json
);

use serde_json::value::RawValue;
fn pointer_syntax(s: &str) -> Result<()> {
    if (!s.is_empty() && !s.starts_with('/'))
        || s.split('~')
            .skip(1)
            .any(|part| !part.starts_with(['0', '1']))
    {
        return Err(arg("Invalid JSON Pointer"));
    }
    Ok(())
}
fn json_pointer(d: Vec<u8>, m: usize, a: &JsonPointer) -> Result<Vec<u8>> {
    if a.pointer.is_empty() {
        return formats::layout(d, m, false);
    }
    // Keep selected numbers and nested values in their original spelling.
    let mut value = serde_json::from_slice::<&RawValue>(&d).map_err(bad)?;
    for (depth, part) in a.pointer.split('/').skip(1).enumerate() {
        if depth >= 128 {
            return Err(limit("pointer depth", 128));
        }
        let raw = value.get();
        value = match raw.as_bytes()[0] {
            b'{' => {
                let fields: std::collections::HashMap<String, &RawValue> =
                    serde_json::from_str(raw).map_err(bad)?;
                fields
                    .get(&part.replace("~1", "/").replace("~0", "~"))
                    .copied()
            }
            b'[' if !part.starts_with('+') && (part == "0" || !part.starts_with('0')) => {
                let items: Vec<&RawValue> = serde_json::from_str(raw).map_err(bad)?;
                part.parse::<usize>()
                    .ok()
                    .and_then(|i| items.get(i).copied())
            }
            _ => None,
        }
        .ok_or_else(|| bad("JSON Pointer target missing"))?;
    }
    formats::layout(value.get().as_bytes().to_vec(), m, false)
}
fn json_to_jsonl(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let rows: Vec<&RawValue> = serde_json::from_slice(&d).map_err(bad)?;
    let mut b = Buffer::new(m);
    for (i, row) in rows.iter().enumerate() {
        if i > 0 {
            b.push(b"\n")?
        }
        b.push(&formats::layout(row.get().as_bytes().to_vec(), m, false)?)?
    }
    Ok(b.bytes)
}
fn jsonl_to_json(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut b = Buffer::new(m);
    b.push(b"[")?;
    for (i, line) in utf8(&d)?.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if b.bytes.len() > 1 {
            b.push(b",")?
        }
        serde_json::from_str::<&RawValue>(line).map_err(|e| bad(format!("Line {}: {e}", i + 1)))?;
        b.push(&formats::layout(line.as_bytes().to_vec(), m, false)?)?
    }
    b.push(b"]")?;
    Ok(b.bytes)
}
