// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Caesar Box Cipher operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Caesar Box Cipher operation
struct CaesarBoxCipher;

impl CaesarBoxCipher {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let mut input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        let table_height = if let Some(arg) = args.first() {
            arg.as_f64().unwrap_or(1.0) as usize
        } else {
            1
        };

        if table_height == 0 {
            return Err(Failure::InvalidArgument {
                name: "Box Height".to_string(),
                reason: "Box Height must be greater than 0".to_string(),
            });
        }

        // Remove spaces
        input_str = input_str.replace(' ', "");

        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let table_width = input_str.chars().count().div_ceil(table_height);

        // Pad with null bytes if needed
        let total_size = table_height * table_width;
        let mut chars: Vec<char> = input_str.chars().collect();
        while chars.len() < total_size {
            chars.push('\0');
        }

        let mut result = String::new();
        for i in 0..table_height {
            for j in (i..chars.len()).step_by(table_height) {
                if chars[j] != '\0' {
                    result.push(chars[j]);
                }
            }
        }

        Ok(result.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 1, max = 4096))]
    box_height: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { box_height: 1 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=4096).contains(&self.box_height) {
            return Err(super::invalid("box_height outside 1..4096"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("caesar_box_cipher", self, data, max, |input, args| {
            CaesarBoxCipher.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("caesar_box_cipher",2970,super::Text,super::Text).with_metadata(info!("encoding","Caesar Box is a transposition cipher used in the Roman Empire, in which letters of the message are written in rows in a square (or a rectangle) and then, read by column.",["编码"],"ABC","text"))}
