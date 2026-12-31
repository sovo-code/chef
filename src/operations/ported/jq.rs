// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Jq operation.
 * -----------------------------------------------------------------------------
 */

use serde_json::Value;

use super::{Failure, Param};

/// Jq operation
struct Jq;

impl Jq {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let query = args.first().and_then(|v| v.as_str()).unwrap_or(".");
        let raw = args.get(1).and_then(|v| v.as_bool()).unwrap_or(false);

        let input_json: Value = serde_json::from_slice(&input)
            .map_err(|e| Failure::InvalidInput(format!("Invalid input JSON: {}", e)))?;

        // Lightweight fallback implementation: support simple `.` and
        // dotted object access like `.a.b[0]` (indices supported as numbers).
        // For complex jq expressions use a proper jaq-core integration later.
        if query == "." {
            if raw {
                if let Some(s) = input_json.as_str() {
                    return Ok(s.to_string().into_bytes());
                }
                if input_json.is_string() {
                    return Ok(input_json.as_str().unwrap_or("").to_string().into_bytes());
                }
                return Ok(serde_json::to_string(&input_json).unwrap().into_bytes());
            } else {
                return Ok(serde_json::to_string(&input_json).unwrap().into_bytes());
            }
        }

        if !query.starts_with('.') {
            return Err(Failure::InvalidInput(
                "Only simple dot-queries supported".to_string(),
            ));
        }

        let mut cur = &input_json;
        for seg in query.split('.') {
            if seg.is_empty() {
                continue;
            }
            // array index?
            if let Ok(idx) = seg.parse::<usize>() {
                if let Some(arr) = cur.as_array() {
                    cur = arr.get(idx).ok_or_else(|| {
                        Failure::InvalidInput(format!("Path segment {} not found", seg))
                    })?;
                    continue;
                } else {
                    return Err(Failure::InvalidInput(format!(
                        "Path segment {} not found",
                        seg
                    )));
                }
            }

            if let Some(map) = cur.as_object() {
                cur = map.get(seg).ok_or_else(|| {
                    Failure::InvalidInput(format!("Path segment {} not found", seg))
                })?;
            } else {
                return Err(Failure::InvalidInput(format!(
                    "Path segment {} not found",
                    seg
                )));
            }
        }

        if raw {
            if let Some(s) = cur.as_str() {
                return Ok(s.to_string().into_bytes());
            }
            // For numbers/booleans return their JSON string form without quotes
            if cur.is_number() || cur.is_boolean() {
                return Ok(serde_json::to_string(cur).unwrap().into_bytes());
            }
            return Ok(serde_json::to_string(cur).unwrap().into_bytes());
        }

        Ok(serde_json::to_string(cur).unwrap().into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    query: String,
    raw: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            query: ".".into(),
            raw: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("jq", self, data, max, |input, args| {
            Jq.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("jq",3820,super::Text,super::Text).with_metadata(info!("format","Select a JSON value by dot path or array index.",["格式"],"{\"value\":1}","text"))}
