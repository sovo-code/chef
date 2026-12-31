// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the BSON deserialise operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use bson::Document;

use super::{Failure, Param};

/// BSON Deserialise operation
///
/// BSON is a computer data interchange format used mainly as a data storage and
/// network transfer format in the MongoDB database. Input data should be in raw
/// bytes format.
struct BsonDeserialise;

impl BsonDeserialise {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let mut cursor = Cursor::new(input);
        let doc = Document::from_reader(&mut cursor)
            .map_err(|e| Failure::InvalidInput(format!("Failed to deserialise BSON: {}", e)))?;

        let json_value = serde_json::to_value(&doc).map_err(|e| {
            Failure::ProcessingError(format!("Failed to convert BSON to JSON: {}", e))
        })?;

        let pretty = serde_json::to_string_pretty(&json_value)
            .map_err(|e| Failure::ProcessingError(format!("Failed to format JSON: {}", e)))?;

        Ok(pretty.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bson_deserialise", self, data, max, |input, args| {
            BsonDeserialise.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bson_deserialise",3560,super::Bytes,super::Text).with_metadata(info!("format","Apply BSON deserialise to local input.",["格式"],"0c0000001061000100000000","hex"))}
