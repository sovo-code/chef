// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the P-list Viewer operation.
 * -----------------------------------------------------------------------------
 */

use plist::Value;

use super::{Failure, Param};

/// P-list Viewer operation
struct PLISTViewer;

impl PLISTViewer {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let value = Value::from_reader(std::io::Cursor::new(input))
            .map_err(|e| Failure::InvalidInput(format!("Invalid PLIST: {}", e)))?;

        let mut output = String::from("plist => \n");
        format_plist_value(&value, &mut output, 0, None);
        output.push_str("/plist");

        Ok(output.into_bytes())
    }
}

fn format_plist_value(value: &Value, output: &mut String, depth: usize, index: Option<usize>) {
    let indent = "\t".repeat(depth);

    let prefix = if let Some(i) = index {
        format!("{indent}{i} => ")
    } else {
        indent.clone()
    };

    match value {
        Value::Dictionary(dict) => {
            output.push_str(&format!("{}{}\n", prefix, "{"));
            for (key, val) in dict {
                let key_prefix = format!("{}\t{} => ", indent, key);
                match val {
                    Value::Dictionary(_) | Value::Array(_) => {
                        output.push_str(&key_prefix);
                        format_plist_value(val, output, depth + 1, None);
                    }
                    _ => {
                        output.push_str(&key_prefix);
                        format_plist_value(val, output, 0, None); // Reset depth for basic values if they are on same line
                    }
                }
            }
            output.push_str(&format!("{}{}\n", indent, "}"));
        }
        Value::Array(arr) => {
            output.push_str(&format!("{}{}\n", prefix, "["));
            for (i, val) in arr.iter().enumerate() {
                format_plist_value(val, output, depth + 1, Some(i));
            }
            output.push_str(&format!("{}]\n", indent));
        }
        Value::String(s) => {
            output.push_str(&format!("\"{}\"\n", s));
        }
        Value::Integer(i) => {
            output.push_str(&format!("{}\n", i));
        }
        Value::Real(f) => {
            output.push_str(&format!("{}\n", f));
        }
        Value::Boolean(b) => {
            output.push_str(&format!("{}\n", b));
        }
        Value::Date(d) => {
            // plist::Date doesn't implement Display, so use Debug formatting
            output.push_str(&format!("{:?}\n", d));
        }
        Value::Data(data) => {
            output.push_str(&format!("{}\n", hex::encode(data)));
        }
        _ => {
            output.push_str("unknown\n");
        }
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("p_list_viewer", self, data, max, |input, args| {
            PLISTViewer.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("p_list_viewer",3570,super::Bytes,super::Text).with_metadata(info!("format","Apply P-list Viewer to local input.",["格式"],"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>name</key><string>Chef</string></dict></plist>","text"))}
