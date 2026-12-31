// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PHP Serialize operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::Value;

use super::{Failure, Param};

/// PHP Serialize operation
struct PHPSerialize;

impl PHPSerialize {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let json: Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Invalid JSON: {}", e)))?;

        let serialized = serialize(&json)?;
        Ok(serialized.into_bytes())
    }
}

fn serialize(value: &Value) -> Result<String, Failure> {
    match value {
        Value::Null => Ok("N;".to_string()),
        Value::Bool(b) => Ok(format!("b:{};", if *b { 1 } else { 0 })),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(format!("i:{};", i))
            } else if let Some(f) = n.as_f64() {
                Ok(format!("d:{};", f))
            } else {
                Err(Failure::ProcessingError("Invalid number".to_string()))
            }
        }
        Value::String(s) => Ok(format!("s:{}:\"{}\";", s.len(), s)),
        Value::Array(arr) => {
            let mut result = format!("a:{}:{{", arr.len());
            for (i, v) in arr.iter().enumerate() {
                result.push_str(&format!("i:{};", i));
                result.push_str(&serialize(v)?);
            }
            result.push('}');
            Ok(result)
        }
        Value::Object(obj) => {
            let mut result = format!("a:{}:{{", obj.len());
            for (k, v) in obj {
                result.push_str(&format!("s:{}:\"{}\";", k.len(), k));
                result.push_str(&serialize(v)?);
            }
            result.push('}');
            Ok(result)
        }
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("php_serialize", self, data, max, |input, args| {
            PHPSerialize.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("php_serialize",3260,super::Text,super::Text).with_metadata(info!("format","Apply PHP Serialize to local input.",["格式"],"[1,2]","text"))}
