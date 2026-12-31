// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate De Bruijn Sequence operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Generate De Bruijn Sequence operation
///
/// Generates a De Bruijn sequence B(k, n) - a cyclic sequence in which every
/// possible subsequence of length n appears exactly once.
struct GenerateDeBruijnSequence;

/// Recursive De Bruijn algorithm (Martin's algorithm).
/// This mirrors the JavaScript implementation exactly.
fn de_bruijn(k: usize, n: usize) -> Vec<u8> {
    let mut a = vec![0u8; k * n + 1];
    let mut sequence: Vec<u8> = Vec::new();

    fn db(a: &mut Vec<u8>, sequence: &mut Vec<u8>, t: usize, p: usize, k: usize, n: usize) {
        if t > n {
            if n.is_multiple_of(p) {
                sequence.extend_from_slice(&a[1..=p]);
            }
            return;
        }
        a[t] = a[t - p];
        db(a, sequence, t + 1, p, k, n);
        for j in (a[t - p] + 1) as usize..k {
            a[t] = j as u8;
            db(a, sequence, t + 1, t, k, n);
        }
    }

    db(&mut a, &mut sequence, 1, 1, k, n);
    sequence
}

impl GenerateDeBruijnSequence {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let k = args.first().and_then(|a| a.as_usize()).unwrap_or(2);
        let n = args.get(1).and_then(|a| a.as_usize()).unwrap_or(3);

        if !(2..=9).contains(&k) {
            return Err(Failure::InvalidArgument {
                name: "Alphabet size (k)".to_string(),
                reason: "Invalid alphabet size, required to be between 2 and 9 (inclusive)."
                    .to_string(),
            });
        }

        if n < 2 {
            return Err(Failure::InvalidArgument {
                name: "Key length (n)".to_string(),
                reason: "Invalid key length, required to be at least 2.".to_string(),
            });
        }

        let permutations = k
            .checked_pow(n as u32)
            .ok_or_else(|| Failure::InvalidArgument {
                name: "k^n".to_string(),
                reason: "Too many permutations, please reduce k^n to under 50,000.".to_string(),
            })?;

        if permutations > 50_000 {
            return Err(Failure::InvalidArgument {
                name: "k^n".to_string(),
                reason: "Too many permutations, please reduce k^n to under 50,000.".to_string(),
            });
        }

        let seq = de_bruijn(k, n);
        let result: String = seq.iter().map(|b| b.to_string()).collect();
        Ok(result.into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 2, max = 10))]
    alphabet_size_k: i64,
    #[schemars(range(min = 2, max = 15))]
    key_length_n: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            alphabet_size_k: 2,
            key_length_n: 3,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(2..=10).contains(&self.alphabet_size_k) {
            return Err(super::invalid("alphabet_size_k outside 2..10"));
        }
        if !(2..=15).contains(&self.key_length_n) {
            return Err(super::invalid("key_length_n outside 2..15"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "generate_de_bruijn_sequence",
            self,
            data,
            max,
            |input, args| GenerateDeBruijnSequence.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_de_bruijn_sequence",3660,super::Text,super::Text).with_metadata(info!("analysis","Generates rolling keycode combinations given a certain alphabet size (k) and key length (n). The result is a De Bruijn sequence B(k,n).",["分析"],"ABC","text"))}
