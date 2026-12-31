// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Cetacean Cipher Decode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Cetacean Cipher Decode operation
struct CetaceanCipherDecode;

impl CetaceanCipherDecode {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        let mut binary_str = String::new();
        for c in input_str.chars() {
            if c == ' ' {
                // Space is encoded as a 16-bit space character in binary (32)
                binary_str.push_str("0000000000100000");
            } else if c == 'e' {
                binary_str.push('1');
            } else if c == 'E' {
                binary_str.push('0');
            }
        }

        let mut result = String::new();
        for chunk in binary_str.as_bytes().chunks(16) {
            if chunk.len() == 16 {
                let chunk_str = std::str::from_utf8(chunk).map_err(|e| {
                    Failure::InvalidInput(format!("invalid UTF-8 in cetacean chunk: {}", e))
                })?;
                if let Ok(code) = u32::from_str_radix(chunk_str, 2)
                    && let Some(c) = std::char::from_u32(code)
                {
                    result.push(c);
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
        super::apply("cetacean_cipher_decode", self, data, max, |input, args| {
            CetaceanCipherDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("cetacean_cipher_decode",2990,super::Text,super::Text).with_metadata(info!("encoding","Decode Cetacean Cipher input. e.g. EEEEEEEEEeeEeEEEEEEEEEEEEeeEeEEe becomes hi",["编码"],"EEEEEEEEEeeEeEEEEEEEEEEEEeeEeEEe","text"))}
