// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Affine Cipher Encode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Affine Cipher Encode operation
///
/// The Affine cipher is a type of monoalphabetic substitution cipher, wherein
/// each letter in an alphabet is mapped to its numeric equivalent, encrypted
/// using a simple mathematical function, (ax + b) % 26, and converted back
/// to a letter.
struct AffineCipherEncode;

impl AffineCipherEncode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let alphabet = "abcdefghijklmnopqrstuvwxyz";

        // Parse a and b parameters
        let a = if !args.is_empty() {
            args[0].as_f64().unwrap_or(1.0)
        } else {
            1.0
        };

        let b = if args.len() > 1 {
            args[1].as_f64().unwrap_or(0.0)
        } else {
            0.0
        };

        // Check that a and b are positive integers
        if a < 0.0 || a != a.floor() || b < 0.0 || b != b.floor() {
            return Err(Failure::InvalidArgument {
                name: "a, b".to_string(),
                reason: "The values of a and b can only be integers.".to_string(),
            });
        }

        let a = a as u32;
        let b = b as u32;

        // Check that a is coprime to 26
        if gcd(a, 26) != 1 {
            return Err(Failure::InvalidArgument {
                name: "a".to_string(),
                reason: "The value of `a` must be coprime to 26.".to_string(),
            });
        }

        let input_str = String::from_utf8_lossy(&input);
        let mut output = String::new();

        for c in input_str.chars() {
            let lower_c = c.to_lowercase().next().unwrap_or(c);
            if let Some(pos) = alphabet.find(lower_c) {
                let pos = pos as u32;
                let new_pos = (a * pos + b) % 26;
                let new_char = alphabet.chars().nth(new_pos as usize).unwrap_or(c);

                if c.is_uppercase() {
                    output.push(new_char.to_uppercase().next().unwrap_or(new_char));
                } else {
                    output.push(new_char);
                }
            } else {
                // Non-alphabetic characters are preserved
                output.push(c);
            }
        }

        Ok(output.into_bytes())
    }
}

/// Calculate the greatest common divisor of two numbers
fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let temp = b;
        b = a % b;
        a = temp;
    }
    a
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min=-10000,max=10000))]
    a: i64,
    #[schemars(range(min=-10000,max=10000))]
    b: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { a: 1, b: 0 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(-10000..=10000).contains(&self.a) {
            return Err(super::invalid("a outside -10000..10000"));
        }
        if !(-10000..=10000).contains(&self.b) {
            return Err(super::invalid("b outside -10000..10000"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("affine_cipher_encode", self, data, max, |input, args| {
            AffineCipherEncode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("affine_cipher_encode",2900,super::Text,super::Text).with_metadata(info!("encoding","The Affine cipher is a type of monoalphabetic substitution cipher, wherein each letter in an alphabet is mapped to its numeric equivalent, encrypted using a simple mathematical function, (ax + b) % 26, and converted back to a letter.",["编码"],"ABC","text"))}
