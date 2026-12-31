// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Rail Fence Cipher Decode operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Rail Fence Cipher Decode operation
///
/// Decodes Strings that were created using the Rail fence Cipher.
struct RailFenceCipherDecode;

impl RailFenceCipherDecode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key: usize = args.first().and_then(|a| a.as_usize()).unwrap_or(2);
        let offset: usize = args.get(1).and_then(|a| a.as_usize()).unwrap_or(0);

        if key < 2 {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Key must be at least 2".to_string(),
            });
        }

        let cipher = String::from_utf8_lossy(&input);

        if key > cipher.chars().count() {
            return Err(Failure::InvalidInput(
                "Key should be smaller than the cipher's length".to_string(),
            ));
        }

        if offset > 0 && offset > cipher.chars().count() {
            return Err(Failure::InvalidInput(
                "Offset has to be a positive integer less than cipher length".to_string(),
            ));
        }

        let cycle = (key - 1) * 2;
        let mut plaintext = vec![' '; cipher.chars().count()];
        let row = |x: usize| (key - 1) - (cycle / 2).abs_diff((x + offset) % cycle);
        let mut positions = vec![vec![]; key];
        for x in 0..plaintext.len() {
            positions[row(x)].push(x);
        }
        for (pos, c) in positions.into_iter().flatten().zip(cipher.chars()) {
            plaintext[pos] = c;
        }
        Ok(plaintext.into_iter().collect::<String>().into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 2, max = 4096))]
    key: i64,
    #[schemars(range(min = 0, max = 65535))]
    offset: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { key: 2, offset: 0 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(2..=4096).contains(&self.key) {
            return Err(super::invalid("key outside 2..4096"));
        }
        if !(0..=65535).contains(&self.offset) {
            return Err(super::invalid("offset outside 0..65535"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "rail_fence_cipher_decode",
            self,
            data,
            max,
            |input, args| RailFenceCipherDecode.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rail_fence_cipher_decode",3270,super::Text,super::Text).with_metadata(info!("encoding","Decodes Strings that were created using the Rail fence Cipher provided a key and an offset.",["编码"],"ABC","text"))}
