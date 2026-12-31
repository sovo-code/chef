// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Protobuf Encode operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::Value;

use super::{Failure, Param};

/// Protobuf Encode operation
struct ProtobufEncode;

impl ProtobufEncode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let json_val: Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Failed to parse input as JSON: {}", e)))?;

        let schema = args.first().and_then(Param::as_str).unwrap_or("");
        if !schema.trim().is_empty() {
            let descriptor =
                super::protobuf_schema::descriptor(schema).map_err(Failure::ProcessingError)?;
            let message = super::protobuf_schema::json_to_message(&json_val, descriptor)
                .map_err(Failure::ProcessingError)?;
            return message
                .write_to_bytes_dyn()
                .map_err(|error| Failure::ProcessingError(error.to_string()));
        }

        let mut output = Vec::new();
        encode_protobuf_val(&json_val, &mut output).map_err(Failure::ProcessingError)?;

        Ok(output)
    }
}

fn encode_protobuf_val(value: &Value, output: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            let mut sorted_keys: Vec<_> = map.keys().collect();
            sorted_keys.sort_by_key(|k| k.parse::<u64>().unwrap_or(0));

            for k in sorted_keys {
                let v = &map[k];
                let field_number: u64 = k
                    .parse()
                    .map_err(|_| format!("Keys must be numeric field numbers, got: {}", k))?;
                if !(1..=536870911).contains(&field_number) {
                    return Err("Invalid Protobuf field number".into());
                }
                encode_field(field_number, v, output)?;
            }
        }
        _ => return Err("Input must be a JSON object".to_string()),
    }
    Ok(())
}

fn encode_field(field_number: u64, value: &Value, output: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => {}
        Value::Bool(b) => {
            write_tag(field_number, 0, output);
            write_varint(if *b { 1 } else { 0 }, output);
        }
        Value::Number(n) => {
            write_tag(field_number, 0, output);
            if let Some(u) = n.as_u64() {
                write_varint(u, output);
            } else if let Some(i) = n.as_i64() {
                write_varint(i as u64, output);
            } else {
                return Err("Float encoding not supported without schema".to_string());
            }
        }
        Value::String(s) => {
            write_tag(field_number, 2, output);
            let bytes = s.as_bytes();
            write_varint(bytes.len() as u64, output);
            output.extend_from_slice(bytes);
        }
        Value::Array(arr) => {
            for item in arr {
                encode_field(field_number, item, output)?;
            }
        }
        Value::Object(_) => {
            write_tag(field_number, 2, output);
            let mut sub_output = Vec::new();
            encode_protobuf_val(value, &mut sub_output)?;
            write_varint(sub_output.len() as u64, output);
            output.extend_from_slice(&sub_output);
        }
    }
    Ok(())
}

fn write_tag(field_number: u64, wire_type: u8, output: &mut Vec<u8>) {
    let tag = (field_number << 3) | (wire_type as u64);
    write_varint(tag, output);
}

fn write_varint(mut value: u64, output: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        output.push(byte);
        if value == 0 {
            break;
        }
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    schema_proto_text: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            schema_proto_text: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("protobuf_encode", self, data, max, |input, args| {
            ProtobufEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("protobuf_encode",3640,super::Text,super::Bytes).with_metadata(info!("format","Encodes JSON into Protobuf bytes. With a .proto schema, JSON field names and types are resolved from the first top-level message. Without a schema, numeric JSON keys are interpreted as field numbers.",["格式"],"{\"1\":150}","text"))}
