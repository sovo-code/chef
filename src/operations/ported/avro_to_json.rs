// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Avro to JSON operation.
 * -----------------------------------------------------------------------------
 */

use apache_avro::Reader;
use serde_json::{Value, json};

use super::{Failure, Param};

/// Avro to JSON operation
struct AvroToJSON;

fn cyberchef_pretty_json(value: &Value) -> Result<String, Failure> {
    use serde::Serialize;
    use serde_json::ser::{PrettyFormatter, Serializer};

    let mut output = Vec::new();
    let formatter = PrettyFormatter::with_indent(b"    ");
    let mut serializer = Serializer::with_formatter(&mut output, formatter);
    value
        .serialize(&mut serializer)
        .map_err(|error| Failure::InvalidInput(format!("Error serializing JSON: {error}")))?;
    String::from_utf8(output).map_err(|error| {
        Failure::ProcessingError(format!("JSON serializer emitted invalid UTF-8: {error}"))
    })
}

impl AvroToJSON {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Err(Failure::InvalidInput(
                "Please provide an input.".to_string(),
            ));
        }

        let force_json = if let Some(arg) = args.first() {
            arg.as_bool().unwrap_or(true)
        } else {
            true
        };

        let reader = Reader::new(&input[..])
            .map_err(|e| Failure::InvalidInput(format!("Error parsing Avro file: {}", e)))?;

        let mut records = Vec::new();
        for value in reader {
            if records.len() >= 65536 {
                return Err(Failure::InvalidInput("Too many records".into()));
            }
            let avro_value = value
                .map_err(|e| Failure::InvalidInput(format!("Error reading Avro record: {}", e)))?;

            let json_value = avro_to_json(avro_value)?;
            records.push(json_value);
        }

        let output = if force_json {
            if records.len() == 1 {
                cyberchef_pretty_json(&records[0])?
            } else {
                cyberchef_pretty_json(&Value::Array(records))?
            }
        } else {
            let mut s = String::new();
            for record in records {
                s.push_str(&serde_json::to_string(&record).map_err(|e| {
                    Failure::InvalidInput(format!("Error serializing JSON: {}", e))
                })?);
                s.push('\n');
            }
            s
        };

        Ok(output.into_bytes())
    }
}

fn avro_to_json(value: apache_avro::types::Value) -> Result<Value, Failure> {
    match value {
        apache_avro::types::Value::Null => Ok(Value::Null),
        apache_avro::types::Value::Boolean(b) => Ok(json!(b)),
        apache_avro::types::Value::Int(i) => Ok(json!(i)),
        apache_avro::types::Value::Long(l) => Ok(json!(l)),
        apache_avro::types::Value::Float(f) => Ok(json!(f)),
        apache_avro::types::Value::Double(d) => Ok(json!(d)),
        apache_avro::types::Value::String(s) => Ok(json!(s)),
        apache_avro::types::Value::Bytes(b) => Ok(json!(b)),
        apache_avro::types::Value::Array(a) => {
            let mut arr = Vec::new();
            for item in a {
                arr.push(avro_to_json(item)?);
            }
            Ok(json!(arr))
        }
        apache_avro::types::Value::Record(mut fields) => {
            let mut map = serde_json::Map::new();
            for (key, value) in fields.drain(..) {
                map.insert(key, avro_to_json(value)?);
            }
            Ok(json!(map))
        }
        apache_avro::types::Value::Map(map) => {
            let mut json_map = serde_json::Map::new();
            for (key, value) in map {
                json_map.insert(key, avro_to_json(value)?);
            }
            Ok(json!(json_map))
        }
        apache_avro::types::Value::Union(_, value) => avro_to_json(*value),
        _ => Err(Failure::InvalidInput("Unsupported Avro type".to_string())),
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    force_valid_json: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            force_valid_json: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("avro_to_json", self, data, max, |input, args| {
            AvroToJSON.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("avro_to_json",4350,super::Bytes,super::Text).with_metadata(info!("format","Converts Avro encoded data into JSON.",["格式"],"4f626a0102166176726f2e736368656d610c226c6f6e6722000000000000000000000000000000000002025400000000000000000000000000000000","hex")).with_sample_args("{}")}
