// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Caret/M-decode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Caret/M-decode operation
struct CaretMdecode;

impl CaretMdecode {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        let mut bytes = Vec::new();
        let mut prev = "";

        for c in input_str.chars() {
            let char_code = c as u32;

            match prev {
                "M-^" => {
                    if (64..=95).contains(&char_code) {
                        bytes.push((char_code + 64) as u8);
                    } else if char_code == 63 {
                        bytes.push(255);
                    } else {
                        bytes.extend_from_slice(&[77, 45, 94, char_code as u8]);
                    }
                    prev = "";
                }
                "M-" => {
                    if c == '^' {
                        prev = "M-^";
                    } else if (32..=126).contains(&char_code) {
                        bytes.push((char_code + 128) as u8);
                        prev = "";
                    } else {
                        bytes.extend_from_slice(&[77, 45, char_code as u8]);
                        prev = "";
                    }
                }
                "M" => {
                    if c == '-' {
                        prev = "M-";
                    } else {
                        bytes.extend_from_slice(&[77, char_code as u8]);
                        prev = "";
                    }
                }
                "^" => {
                    if (64..=126).contains(&char_code) {
                        bytes.push((char_code - 64) as u8);
                    } else if char_code == 63 {
                        bytes.push(127);
                    } else {
                        bytes.extend_from_slice(&[94, char_code as u8]);
                    }
                    prev = "";
                }
                _ => {
                    if c == 'M' {
                        prev = "M";
                    } else if c == '^' {
                        prev = "^";
                    } else {
                        bytes.push(char_code as u8);
                    }
                }
            }
        }

        // CyberChef implementation does not seem to handle trailing 'M' or '^'
        // But for completeness we should probably add them if we wanted to be robust.
        // Given the instructions, we stick to the JS logic.

        Ok(bytes)
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("caret_m_decode", self, data, max, |input, args| {
            CaretMdecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("caret_m_decode",2980,super::Text,super::Bytes).with_metadata(info!("encoding","Apply Caret/M-decode to local input.",["编码"],"^A","text"))}
