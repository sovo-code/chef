// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bacon Cipher Decode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Bacon Cipher Decode operation
///
/// Bacon's cipher or the Baconian cipher is a method of steganography devised by
/// Francis Bacon in 1605. A message is concealed in the presentation of text,
/// rather than its content.
struct BaconCipherDecode;

impl BaconCipherDecode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let alphabet = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("Standard (I=J and U=V)");
        let translation = args.get(1).and_then(|a| a.as_str()).unwrap_or("0/1");
        let invert = args.get(2).and_then(|a| a.as_bool()).unwrap_or(false);

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        // Get alphabet
        let alphabet_obj = match alphabet {
            "Standard (I=J and U=V)" => "ABCDEFGHIKLMNOPQRSTUWXYZ".to_string(),
            "Complete" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_string(),
            _ => "ABCDEFGHIKLMNOPQRSTUWXYZ".to_string(),
        };

        let mut cleaned_input = input_str.clone();

        // Clear invalid characters based on translation
        match translation {
            "0/1" => {
                cleaned_input = cleaned_input.replace(|c: char| c != '0' && c != '1', "");
            }
            "A/B" => {
                cleaned_input = cleaned_input
                    .replace(|c: char| c != 'A' && c != 'B' && c != 'a' && c != 'b', "");
            }
            "Case" => {
                // For Case translation, convert to 0/1 based on uppercase/lowercase
                let mut result = String::new();
                for c in cleaned_input.chars() {
                    if c.is_uppercase() {
                        result.push('1');
                    } else if c.is_lowercase() {
                        result.push('0');
                    }
                }
                cleaned_input = result;
            }
            "A-M/N-Z first letter" => {
                // For A-M/N-Z translation, check first letter of each word
                let mut result = String::new();
                for word in cleaned_input.split_whitespace() {
                    if let Some(first_char) = word.chars().next() {
                        let upper_first = first_char.to_ascii_uppercase();
                        if ('A'..='M').contains(&upper_first) {
                            result.push('0');
                        } else if ('N'..='Z').contains(&upper_first) {
                            result.push('1');
                        }
                    }
                }
                cleaned_input = result;
            }
            _ => {
                cleaned_input = cleaned_input.replace(|c: char| c != '0' && c != '1', "");
            }
        }

        // Normalize A/B to 0/1
        if translation == "A/B" {
            cleaned_input = cleaned_input
                .replace(['A', 'a'], "0")
                .replace(['B', 'b'], "1");
        }

        if invert {
            cleaned_input = cleaned_input
                .replace('0', "x")
                .replace('1', "0")
                .replace('x', "1");
        }

        // Group into 5-character chunks
        let chunks: Vec<String> = cleaned_input
            .chars()
            .collect::<Vec<char>>()
            .chunks(5)
            .map(|chunk| chunk.iter().collect::<String>())
            .collect();

        let mut output = String::new();
        for chunk in chunks {
            if let Ok(code) = u8::from_str_radix(&chunk, 2) {
                let idx = code as usize;
                if idx < alphabet_obj.len() {
                    let ch = alphabet_obj.chars().nth(idx).ok_or_else(|| {
                        Failure::ProcessingError(format!("index {} out of alphabet range", idx))
                    })?;
                    output.push(ch);
                } else {
                    output.push('?');
                }
            }
        }

        Ok(output.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum AlphabetChoice {
    #[serde(rename = "Standard (I=J and U=V)")]
    V0,
    #[serde(rename = "Complete")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum TranslationChoice {
    #[serde(rename = "0/1")]
    V0,
    #[serde(rename = "A/B")]
    V1,
    #[serde(rename = "Case")]
    V2,
    #[serde(rename = "A-M/N-Z")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    alphabet: AlphabetChoice,
    translation: TranslationChoice,
    invert_translation: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            alphabet: AlphabetChoice::V0,
            translation: TranslationChoice::V0,
            invert_translation: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bacon_cipher_decode", self, data, max, |input, args| {
            BaconCipherDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bacon_cipher_decode",2930,super::Text,super::Text).with_metadata(info!("encoding","Bacon's cipher or the Baconian cipher is a method of steganography devised by Francis Bacon in 1605. A message is concealed in the presentation of text, rather than its content.",["编码"],"00000 00001 00010","text"))}
