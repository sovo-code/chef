// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the SHA0 operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// SHA0 operation
///
/// SHA-0 is the original 160-bit hash function published in 1993 under the
/// name 'SHA'. It was withdrawn shortly after publication due to a significant
/// flaw and replaced by the slightly revised version SHA-1. The key difference
/// is that SHA-0 does not rotate expanded message-schedule words.
struct SHA0;

impl SHA0 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let rounds = args.first().and_then(|a| a.as_usize()).unwrap_or(80);
        if !(16..=80).contains(&rounds) {
            return Err(Failure::InvalidArgument {
                name: "Rounds".to_string(),
                reason: "Rounds must be between 16 and 80".to_string(),
            });
        }
        Ok(sha0_hex(&input, rounds).into_bytes())
    }
}

/// SHA-0 digest as lowercase hexadecimal.
///
/// Exposed so other operations can report a real SHA-0 value. `Generate all
/// hashes` previously substituted SHA-1 here, which differs from SHA-0 by a
/// single rotate in the message schedule, and so published a SHA-1 digest
/// under the SHA-0 label.
pub fn sha0_hex(input: &[u8], rounds: usize) -> String {
    let mut message = input.to_vec();
    let bit_len = (message.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    for block in message.as_chunks::<64>().0 {
        let mut words = [0u32; 80];
        for (index, word) in block.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*word);
        }
        for index in 16..80 {
            // SHA-0 omits the rotate-left-1 that SHA-1 applies here.
            words[index] =
                words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16];
        }
        let [mut a, mut b, mut c, mut d, mut e] = state;
        for (index, word) in words.iter().take(rounds).enumerate() {
            let (function, constant) = match index {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let next = a
                .rotate_left(5)
                .wrapping_add(function)
                .wrapping_add(e)
                .wrapping_add(constant)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = next;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
    state
        .into_iter()
        .map(|word| format!("{word:08x}"))
        .collect()
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 80, max = 80))]
    rounds: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self { rounds: 80 }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(80..=80).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 80..80"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("sha0", self, data, max, |input, args| {
            SHA0.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("sha0",4030,super::Bytes,super::Text).with_metadata(info!("hash","Apply SHA0 to local input.",["校验"],"ABC","text")).with_sample_args("{}")}
