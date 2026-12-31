// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Extract ID3 operation.
 * -----------------------------------------------------------------------------
 */

use lofty::prelude::*;
use serde_json::json;

use super::{Failure, Param};

/// Extract ID3 operation
struct ExtractID3;

impl ExtractID3 {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let mut reader = std::io::Cursor::new(&input);
        let tagged_file = lofty::probe::Probe::new(&mut reader)
            .guess_file_type()
            .map_err(|e| Failure::ProcessingError(format!("Failed to guess file type: {}", e)))?
            .read()
            .map_err(|e| Failure::ProcessingError(format!("Failed to read metadata: {}", e)))?;

        let mut tags_json = serde_json::Map::new();

        if let Some(tag) = tagged_file.primary_tag() {
            for item in tag.items() {
                let key = format!("{:?}", item.key());
                let value = item.value().text().unwrap_or("").to_string();
                tags_json.insert(
                    key.clone(),
                    json!({
                        "Description": key,
                        "Data": value
                    }),
                );
            }
        }

        let result = json!({
            "Type": "ID3",
            "Tags": tags_json
        });

        serde_json::to_vec_pretty(&result)
            .map_err(|e| Failure::ProcessingError(format!("Failed to serialize JSON: {}", e)))
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("extract_id3", self, data, max, |input, args| {
            ExtractID3.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("extract_id3",3590,super::Bytes,super::Text).with_metadata(info!("extract","This operation extracts ID3 metadata from an MP3 file.",["提取"],"4944330300000000001054495432000000060000005469746c65fffb90640000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000fffb90640000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","hex"))}
