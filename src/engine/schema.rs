use crate::{engine::Result, registry};
use serde_json::{Value, json};

// Mirror normalize(): ASCII case folding plus Rust's Unicode whitespace.
fn pattern(name: &str) -> String {
    let mut variants = vec![name_pattern(name)];
    for &(alias, target) in registry::ALIASES {
        if name == target {
            variants.push(name_pattern(alias))
        }
    }
    variants.join("|")
}
fn name_pattern(name: &str) -> String {
    const WS: &str =
        r"[\u0009-\u000d\u0020\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]";
    let mut regex = format!("^{WS}*");
    for ch in name.chars() {
        match ch {
            '_' => regex.push_str(&format!("(?:_|{WS}+)")),
            'a'..='z' => regex.push_str(&format!("[{ch}{}]", ch.to_ascii_uppercase())),
            '0'..='9' => regex.push(ch),
            _ => {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    regex.push_str(&format!(r"\u{unit:04x}"))
                }
            }
        }
    }
    format!("{regex}{WS}*$")
}

pub fn recipe_schema(max_steps: usize) -> Result<Value> {
    let mut branches = Vec::new();
    for &name in registry::names()? {
        let schema = (registry::lookup(name)?.schema)();
        let mut required = json!(["op"]);
        let mut prefix = Vec::new();
        let mut min = 0;
        // serde_json/preserve_order keeps the same declaration order as Serde's tuple decoder.
        if let Some(fields) = schema["properties"].as_object() {
            for (key, field) in fields {
                let mut item = field.clone();
                item["title"] = json!(key);
                prefix.push(item);
                if schema["required"]
                    .as_array()
                    .is_some_and(|keys| keys.iter().any(|k| k == key))
                {
                    min = prefix.len();
                }
            }
        }
        if min > 0 {
            required = json!(["op", "args"])
        }
        let mut args = json!({"type":"array","minItems":min,"maxItems":prefix.len(),"items":false});
        if !prefix.is_empty() {
            args["prefixItems"] = Value::Array(prefix)
        }
        branches.push(json!({
            "title":name,"type":"object","additionalProperties":false,
            "required":required,
            "properties":{"op":{"type":"string","pattern":pattern(name),"examples":[name]},"args":args,"disabled":{"type":"boolean","default":false}}
        }));
    }
    Ok(json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "title":"Chef Recipe","type":"array","minItems":1,"maxItems":max_steps,
        "items":{"oneOf":branches}
    }))
}
