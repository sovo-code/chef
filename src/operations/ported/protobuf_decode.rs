// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Protobuf Decode operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::{Map, Value};

use super::{Failure, Param};

/// Protobuf Decode operation
struct ProtobufDecode;

impl ProtobufDecode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(b"{}".to_vec());
        }

        let schema = args.first().and_then(Param::as_str).unwrap_or("");
        if !schema.trim().is_empty() {
            let descriptor =
                super::protobuf_schema::descriptor(schema).map_err(Failure::ProcessingError)?;
            let message = descriptor
                .parse_from_bytes(&input)
                .map_err(|error| Failure::ProcessingError(error.to_string()))?;
            let show_types = args.get(2).and_then(Param::as_bool).unwrap_or(false);
            let mut decoded = super::protobuf_schema::message_json(&*message, show_types);
            if args.get(1).and_then(Param::as_bool).unwrap_or(false) {
                use protobuf::UnknownValueRef::*;
                let mut fields = std::collections::BTreeMap::<u32, Vec<Value>>::new();
                for (number, raw) in message.unknown_fields_dyn().iter() {
                    let v = match raw {
                        Varint(v) | Fixed64(v) => Value::from(v),
                        Fixed32(v) => Value::from(v),
                        LengthDelimited(v) => Value::from(hex::encode(v)),
                    };
                    fields.entry(number).or_default().push(v);
                }
                for (k, mut values) in fields {
                    decoded["_unknown"][k.to_string()] = if values.len() == 1 {
                        values.remove(0)
                    } else {
                        Value::Array(values)
                    };
                }
            }
            return serde_json::to_vec_pretty(&decoded)
                .map_err(|error| Failure::ProcessingError(error.to_string()));
        }

        let decoded = decode_protobuf(&input, 0).map_err(Failure::ProcessingError)?;
        serde_json::to_vec_pretty(&decoded).map_err(|e| Failure::ProcessingError(e.to_string()))
    }
}

fn decode_protobuf(data: &[u8], depth: usize) -> Result<Value, String> {
    if depth > 32 {
        return Err("Protobuf nesting limit".to_owned());
    }
    let mut offset = 0;
    let mut map = Map::new();

    while offset < data.len() {
        if offset >= data.len() {
            break;
        }

        let tag = read_varint(data, &mut offset)?;
        let wire_type = tag & 0x07;
        let field_number = tag >> 3;
        if !(1..=536870911).contains(&field_number) {
            return Err("Invalid field number".into());
        }

        let value = match wire_type {
            0 => {
                // Varint
                Value::from(read_varint(data, &mut offset)?)
            }
            1 => {
                // 64-bit
                if offset + 8 > data.len() {
                    return Err("Unexpected end of data (64-bit)".to_string());
                }
                let bytes = &data[offset..offset + 8];
                offset += 8;
                Value::from(u64::from_le_bytes(bytes.try_into().unwrap()))
            }
            2 => {
                // Length-delimited
                let len = read_varint(data, &mut offset)? as usize;
                if offset.saturating_add(len) > data.len() {
                    return Err("Unexpected end of data (len-delimited)".to_string());
                }
                let sub_data = &data[offset..offset + len];
                offset += len;

                // Try to parse as sub-message
                match decode_protobuf(sub_data, depth + 1) {
                    Ok(sub_val) => sub_val,
                    Err(_) => {
                        // If it fails, treat as string or hex
                        match String::from_utf8(sub_data.to_vec()) {
                            Ok(s) => Value::from(s),
                            Err(_) => Value::from(hex::encode(sub_data)),
                        }
                    }
                }
            }
            5 => {
                // 32-bit
                if offset + 4 > data.len() {
                    return Err("Unexpected end of data (32-bit)".to_string());
                }
                let bytes = &data[offset..offset + 4];
                offset += 4;
                Value::from(u32::from_le_bytes(bytes.try_into().unwrap()))
            }
            _ => return Err(format!("Unknown wire type: {}", wire_type)),
        };

        let key = field_number.to_string();
        if let Some(existing) = map.get_mut(&key) {
            if let Some(arr) = existing.as_array_mut() {
                arr.push(value);
            } else {
                let old = existing.take();
                *existing = Value::Array(vec![old, value]);
            }
        } else {
            map.insert(key, value);
        }
    }

    Ok(Value::Object(map))
}

fn read_varint(data: &[u8], offset: &mut usize) -> Result<u64, String> {
    let mut result = 0u64;
    let mut shift = 0;
    loop {
        if *offset >= data.len() {
            return Err("Unexpected end of data (varint)".to_string());
        }
        let byte = data[*offset];
        *offset += 1;
        if shift == 63 && byte > 1 {
            return Err("Varint overflow".into());
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            return Err("Varint too long".to_string());
        }
    }
    Ok(result)
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    schema_proto_text: String,
    show_unknown_fields: bool,
    show_types: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            schema_proto_text: "".into(),
            show_unknown_fields: false,
            show_types: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("protobuf_decode", self, data, max, |input, args| {
            ProtobufDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("protobuf_decode",3650,super::Bytes,super::Text).with_metadata(info!("format","Decodes Protobuf bytes to JSON. With a .proto schema, field names and declared types are used. Without a schema, wire fields are represented by numeric keys.",["格式"],"089601","hex"))}
