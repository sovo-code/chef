// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Cetacean Cipher Encode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Cetacean Cipher Encode operation
struct CetaceanCipherEncode;

impl CetaceanCipherEncode {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        let mut result = String::new();
        for c in input_str.chars() {
            if c == ' ' {
                result.push(' ');
            } else {
                let code = c as u32;
                // CyberChef uses 16-bit binary representation
                for i in (0..16).rev() {
                    if (code >> i) & 1 == 1 {
                        result.push('e');
                    } else {
                        result.push('E');
                    }
                }
            }
        }

        Ok(result.into_bytes())
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("cetacean_cipher_encode", self, data, max, |input, args| {
            CetaceanCipherEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("cetacean_cipher_encode",3000,super::Text,super::Text).with_metadata(info!("encoding","Converts any input into Cetacean Cipher. e.g. hi becomes EEEEEEEEEeeEeEEEEEEEEEEEEeeEeEEe",["编码"],"ABC","text"))}
