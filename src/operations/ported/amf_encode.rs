// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the AMF Encode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// AMF Encode operation
///
/// Action Message Format (AMF) is a binary format used to serialize object
/// graphs such as ActionScript objects and XML, or send messages between an
/// Adobe Flash client and a remote service.
struct AmfEncode;

impl AmfEncode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let format = args.first().and_then(Param::as_str).unwrap_or("AMF3");
        let json: serde_json::Value = serde_json::from_slice(&input)
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;
        let value = match format {
            "AMF0" => amf::Value::Amf0(to_amf0(&json)?),
            "AMF3" => amf::Value::Amf3(to_amf3(&json)?),
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Format".into(),
                    reason: "Expected AMF0 or AMF3".into(),
                });
            }
        };
        let mut output = Vec::new();
        value
            .write_to(&mut output)
            .map_err(|error| Failure::ProcessingError(error.to_string()))?;
        Ok(output)
    }
}

fn to_amf0(value: &serde_json::Value) -> Result<amf::Amf0Value, Failure> {
    use amf::Amf0Value as A;
    Ok(match value {
        serde_json::Value::Null => A::Null,
        serde_json::Value::Bool(value) => A::Boolean(*value),
        serde_json::Value::Number(value) => {
            A::Number(value.as_f64().ok_or_else(|| {
                Failure::InvalidInput("AMF0 number is outside the f64 range".into())
            })?)
        }
        serde_json::Value::String(value) => A::String(value.clone()),
        serde_json::Value::Array(values) => A::Array {
            entries: values.iter().map(to_amf0).collect::<Result<_, _>>()?,
        },
        serde_json::Value::Object(values) => A::Object {
            class_name: None,
            entries: values
                .iter()
                .map(|(key, value)| {
                    Ok(amf::Pair {
                        key: key.clone(),
                        value: to_amf0(value)?,
                    })
                })
                .collect::<Result<_, Failure>>()?,
        },
    })
}

fn to_amf3(value: &serde_json::Value) -> Result<amf::Amf3Value, Failure> {
    use amf::Amf3Value as A;
    Ok(match value {
        serde_json::Value::Null => A::Null,
        serde_json::Value::Bool(value) => A::Boolean(*value),
        serde_json::Value::Number(value) => {
            if let Some(integer) = value
                .as_i64()
                .filter(|value| (-268_435_456..=268_435_455).contains(value))
            {
                A::Integer(integer as i32)
            } else {
                A::Double(value.as_f64().ok_or_else(|| {
                    Failure::InvalidInput("AMF3 number is outside the f64 range".into())
                })?)
            }
        }
        serde_json::Value::String(value) => A::String(value.clone()),
        serde_json::Value::Array(values) => A::Array {
            assoc_entries: Vec::new(),
            dense_entries: values.iter().map(to_amf3).collect::<Result<_, _>>()?,
        },
        serde_json::Value::Object(values) => A::Object {
            class_name: None,
            sealed_count: 0,
            entries: values
                .iter()
                .map(|(key, value)| {
                    Ok(amf::Pair {
                        key: key.clone(),
                        value: to_amf3(value)?,
                    })
                })
                .collect::<Result<_, Failure>>()?,
        },
    })
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum FormatChoice {
    #[serde(rename = "AMF3")]
    V0,
    #[serde(rename = "AMF0")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    format: FormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            format: FormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("amf_encode", self, data, max, |input, args| {
            AmfEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("amf_encode",2920,super::Text,super::Bytes).with_metadata(info!("format","Apply AMF Encode to local input.",["格式"],"\"AB\"","text"))}
