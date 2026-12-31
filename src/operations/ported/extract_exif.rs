// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Extract EXIF operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use exif::Reader;

use super::{Failure, Param};

/// Extract EXIF operation
struct ExtractEXIF;

impl ExtractEXIF {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Err(Failure::InvalidInput("No input data.".to_string()));
        }

        let mut cursor = Cursor::new(&input);
        let reader = Reader::new();
        let exif = match reader.read_from_container(&mut cursor) {
            Ok(exif) => exif,
            Err(e) => {
                return Err(Failure::ProcessingError(format!(
                    "Could not extract EXIF data from image: {}",
                    e
                )));
            }
        };

        let mut lines = Vec::new();
        let mut count = 0;

        for field in exif.fields() {
            lines.push(format!(
                "{}: {}",
                field.tag,
                field.display_value().with_unit(&exif)
            ));
            count += 1;
        }

        let mut output = format!("Found {} tags.\n\n", count);
        output.push_str(&lines.join("\n"));

        Ok(output.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("extract_exif", self, data, max, |input, args| {
            ExtractEXIF.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("extract_exif",3060,super::Bytes,super::Text).with_metadata(info!("extract","Apply Extract EXIF to local input.",["提取"],"49492a000800000001000f010200060000001a0000000000000043616e6f6e00","hex"))}
