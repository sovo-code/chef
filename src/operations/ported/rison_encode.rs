// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Rison Encode operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::Value;

use super::{Failure, Param};

/// Rison Encode operation
struct RisonEncode;

impl RisonEncode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let value: Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Invalid JSON input: {}", e)))?;

        let encode_option = args.first().and_then(|a| a.as_str()).unwrap_or("Encode");

        let mut result = String::new();
        match encode_option {
            "Encode" => encode_value(&value, &mut result),
            "Encode Object" => {
                if let Value::Object(_) = value {
                    encode_value(&value, &mut result);
                } else {
                    return Err(Failure::InvalidInput(
                        "Input must be a JSON object for 'Encode Object'".to_string(),
                    ));
                }
            }
            "Encode Array" => {
                if let Value::Array(_) = value {
                    encode_value(&value, &mut result);
                } else {
                    return Err(Failure::InvalidInput(
                        "Input must be a JSON array for 'Encode Array'".to_string(),
                    ));
                }
            }
            "Encode URI" => {
                encode_value(&value, &mut result);
                // Simple URI encoding of characters that are not URI-safe but used by Rison if needed.
                // Actually Rison is designed to be URI-safe.
                // CyberChef's Rison.encode_uri does more aggressive encoding.
                result = result
                    .replace(' ', "%20")
                    .replace('#', "%23")
                    .replace('&', "%26")
                    .replace('+', "%2B")
                    .replace('=', "%3D");
            }
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Encode Option".to_string(),
                    reason: format!("Invalid encode option: {}", encode_option),
                });
            }
        }

        Ok(result.into_bytes())
    }
}

fn encode_value(value: &Value, s: &mut String) {
    match value {
        Value::Null => s.push_str("!n"),
        Value::Bool(b) => s.push_str(if *b { "!t" } else { "!f" }),
        Value::Number(n) => s.push_str(&n.to_string()),
        Value::String(val) => encode_string(val, s),
        Value::Array(arr) => {
            s.push_str("!(");
            for (i, v) in arr.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                encode_value(v, s);
            }
            s.push(')');
        }
        Value::Object(map) => {
            s.push('(');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                encode_string(k, s);
                s.push(':');
                encode_value(v, s);
            }
            s.push(')');
        }
    }
}

fn encode_string(val: &str, s: &mut String) {
    if val.is_empty() {
        s.push_str("''");
        return;
    }

    // Check if it's a "simple" string
    // Rison simple string: first char is alpha or _ or /, rest are alphanumeric or _ or / or - or .
    // Wait, some definitions are stricter. Let's use a safe subset.
    let first = val.chars().next().unwrap();
    let is_simple = (first.is_ascii_alphabetic() || first == '_' || first == '/')
        && val
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '/' || c == '-' || c == '.');

    if is_simple {
        s.push_str(val);
    } else {
        s.push('\'');
        for c in val.chars() {
            if c == '\'' || c == '!' {
                s.push('!');
            }
            s.push(c);
        }
        s.push('\'');
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EncodeOptionChoice {
    #[serde(rename = "Encode")]
    V0,
    #[serde(rename = "Encode Object")]
    V1,
    #[serde(rename = "Encode Array")]
    V2,
    #[serde(rename = "Encode URI")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    encode_option: EncodeOptionChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            encode_option: EncodeOptionChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rison_encode", self, data, max, |input, args| {
            RisonEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rison_encode",3320,super::Text,super::Text).with_metadata(info!("format","Apply Rison Encode to local input.",["格式"],"{\"a\":1}","text"))}
