// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SNEFRU operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// SNEFRU operation
///
/// SNEFRU is a cryptographic hash function invented by Ralph Merkle in 1990
/// while working at Xerox PARC. The function supports 128-bit and 256-bit output.
/// It was named after the Egyptian Pharaoh Sneferu, continuing the tradition of
/// the Khufu and Khafre block ciphers.
///
/// The original design of SNEFRU was shown to be insecure by Eli Biham and Adi
/// Shamir who were able to use differential cryptanalysis to find hash collisions.
/// The design was then modified by increasing the number of iterations of the main
/// pass of the algorithm from two to eight.
struct Snefru;

impl Snefru {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let size = args.first().and_then(|a| a.as_usize()).unwrap_or(256);
        let rounds = args.get(1).and_then(|a| a.as_usize()).unwrap_or(8);

        if size != 256 {
            return Err(Failure::InvalidArgument {
                name: "Size".to_string(),
                reason: "Only the standardized 256-bit SNEFRU variant is supported".to_string(),
            });
        }

        if rounds != 8 {
            return Err(Failure::InvalidArgument {
                name: "Rounds".to_string(),
                reason: "Only the strengthened 8-round SNEFRU variant is supported".to_string(),
            });
        }

        let digest = allthehashes::SNEFRU256
            .hash(&input)
            .ok_or_else(|| Failure::ProcessingError("SNEFRU hashing failed".to_string()))?;
        Ok(hex::encode(digest).into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 256, max = 256))]
    size: i64,
    #[schemars(range(min = 8, max = 8))]
    rounds: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            size: 256,
            rounds: 8,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(256..=256).contains(&self.size) {
            return Err(super::invalid("size outside 256..256"));
        }
        if !(8..=8).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 8..8"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("snefru", self, data, max, |input, args| {
            Snefru.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("snefru",4040,super::Bytes,super::Text).with_metadata(info!("hash","Apply SNEFRU to local input.",["校验"],"ABC","text")).with_sample_args("{}")}
