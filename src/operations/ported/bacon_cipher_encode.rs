// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bacon Cipher Encode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Bacon Cipher Encode operation
///
/// Bacon's cipher or the Baconian cipher is a method of steganography devised by
/// Francis Bacon in 1605. A message is concealed in the presentation of text,
/// rather than its content.
struct BaconCipherEncode;

impl BaconCipherEncode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let alphabet = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("Standard (I=J and U=V)");
        let translation = args.get(1).and_then(|a| a.as_str()).unwrap_or("0/1");
        let keep = args.get(2).and_then(|a| a.as_bool()).unwrap_or(false);
        let invert = args.get(3).and_then(|a| a.as_bool()).unwrap_or(false);

        let input_str = String::from_utf8(input)
            .map_err(|_| Failure::InvalidInput("Invalid UTF-8".to_string()))?;

        // Get alphabet
        let alphabet_obj = match alphabet {
            "Standard (I=J and U=V)" => "ABCDEFGHIKLMNOPQRSTUWXYZ",
            "Complete" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            _ => "ABCDEFGHIKLMNOPQRSTUWXYZ",
        };

        let mut output = String::new();

        for c in input_str.chars() {
            if let Some(pos) = alphabet_obj.find(c.to_ascii_uppercase()) {
                let code = pos as u8;
                let bacon = format!("{:05b}", code);
                output.push_str(&bacon);
            } else {
                if keep {
                    output.push(c);
                }
            }
        }

        if invert {
            output = output.replace('0', "x").replace('1', "0").replace('x', "1");
        }

        if !keep {
            output = output
                .chars()
                .filter(|c| *c == '0' || *c == '1')
                .collect::<String>();
            // Group into 5-character chunks
            output = output
                .chars()
                .collect::<Vec<char>>()
                .chunks(5)
                .map(|chunk| chunk.iter().collect::<String>())
                .collect::<Vec<String>>()
                .join(" ");
        }

        if translation == "A/B" {
            output = output.replace('0', "A").replace('1', "B");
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
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    alphabet: AlphabetChoice,
    translation: TranslationChoice,
    keep_extra_characters: bool,
    invert_translation: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            alphabet: AlphabetChoice::V0,
            translation: TranslationChoice::V0,
            keep_extra_characters: false,
            invert_translation: false,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bacon_cipher_encode", self, data, max, |input, args| {
            BaconCipherEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bacon_cipher_encode",2940,super::Text,super::Text).with_metadata(info!("encoding","Bacon's cipher or the Baconian cipher is a method of steganography devised by Francis Bacon in 1605. A message is concealed in the presentation of text, rather than its content.",["编码"],"ABC","text"))}
