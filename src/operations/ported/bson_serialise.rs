// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the BSON serialise operation.
 * -----------------------------------------------------------------------------
 */

use bson::{Document, to_document};

use super::{Failure, Param};

/// BSON Serialise operation
///
/// BSON is a computer data interchange format used mainly as a data storage and
/// network transfer format in the MongoDB database. Input data should be valid JSON.
struct BsonSerialise;

impl BsonSerialise {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let text = String::from_utf8_lossy(&input);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }

        let json_value: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| Failure::InvalidInput(format!("Invalid JSON: {}", e)))?;

        let doc: Document = match &json_value {
            serde_json::Value::Object(_) => to_document(&json_value).map_err(|e| {
                Failure::ProcessingError(format!("Failed to convert JSON to BSON document: {}", e))
            })?,
            _ => {
                return Err(Failure::InvalidInput(
                    "Input JSON must be an object (document) for BSON serialisation".to_string(),
                ));
            }
        };

        let mut buf = Vec::new();
        doc.to_writer(&mut buf)
            .map_err(|e| Failure::ProcessingError(format!("Failed to serialise BSON: {}", e)))?;

        Ok(buf)
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bson_serialise", self, data, max, |input, args| {
            BsonSerialise.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bson_serialise",3550,super::Text,super::Bytes).with_metadata(info!("format","Apply BSON serialise to local input.",["格式"],"{\"a\":1}","text"))}
