// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Bifid Cipher Decode operation.
 * -----------------------------------------------------------------------------
 */

use itertools::Itertools;

use super::{Failure, Param};

/// Bifid Cipher Decode operation
///
/// The Bifid cipher is a cipher which uses a Polybius square in conjunction
/// with transposition, which can be fairly difficult to decipher without
/// knowing the alphabet keyword.
struct BifidCipherDecode;

impl BifidCipherDecode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let keyword_str = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("")
            .to_uppercase()
            .replace('J', "I");

        if !keyword_str.is_empty() && !keyword_str.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(Failure::InvalidInput(
                "The key must consist only of letters in the English alphabet".to_string(),
            ));
        }

        let alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ";
        let polybius = gen_polybius_square(&keyword_str);

        let input_str = String::from_utf8_lossy(&input);
        let input_upper = input_str.replace('J', "I");

        let mut output = String::new();
        let mut count = 0;
        let mut trans = String::new();
        let mut structure: Vec<String> = Vec::new();

        for letter in input_upper.chars() {
            let alp_ind = alpha.contains(letter);
            if alp_ind {
                for (i, row) in polybius.iter().enumerate() {
                    if let Some(col) = row.iter().position(|&c| c == letter) {
                        trans.push_str(&format!("{}{}", i, col));
                        if alpha.contains(letter) {
                            structure.push("true".to_string());
                        } else {
                            structure.push("false".to_string());
                        }
                        break;
                    }
                }
            } else {
                structure.push(letter.to_string());
            }
        }

        for pos in structure.iter() {
            if pos == "true" || pos == "false" {
                let coords = [
                    trans
                        .chars()
                        .nth(count)
                        .unwrap_or('0')
                        .to_digit(10)
                        .unwrap_or(0) as usize,
                    trans
                        .chars()
                        .nth(count + trans.len() / 2)
                        .unwrap_or('0')
                        .to_digit(10)
                        .unwrap_or(0) as usize,
                ];

                let c = polybius[coords[0]][coords[1]];
                output.push(if pos == "true" {
                    c
                } else {
                    c.to_ascii_lowercase()
                });
                count += 1;
            } else {
                output.push_str(pos);
            }
        }

        Ok(output.into_bytes())
    }
}

fn gen_polybius_square(keyword: &str) -> Vec<Vec<char>> {
    let mut key = keyword.to_uppercase();
    key = key.replace('J', "I");
    key = key.chars().unique().collect::<String>();

    let alpha = "ABCDEFGHIKLMNOPQRSTUVWXYZ";
    let mut square_str = key;
    for c in alpha.chars() {
        if !square_str.contains(c) {
            square_str.push(c);
        }
    }

    let mut square = Vec::new();
    for row in square_str.as_bytes().chunks(5) {
        square.push(row.iter().map(|&b| b as char).collect::<Vec<char>>());
    }

    square
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    keyword: String,
}
impl Default for Params {
    fn default() -> Self {
        Self { keyword: "".into() }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("bifid_cipher_decode", self, data, max, |input, args| {
            BifidCipherDecode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("bifid_cipher_decode",2950,super::Text,super::Text).with_metadata(info!("encoding","The Bifid cipher is a cipher which uses a Polybius square in conjunction with transposition, which can be fairly difficult to decipher without knowing the alphabet keyword.",["编码"],"ABC","text"))}
