// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the CipherSaber2 Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// CipherSaber2 Decrypt operation
struct CipherSaber2Decrypt;

impl CipherSaber2Decrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.len() < 10 {
            return Err(Failure::InvalidInput(
                "Input must be at least 10 bytes (IV prepended to ciphertext)".to_string(),
            ));
        }

        let key = super::key_bytes(&args[0])?;
        if key.is_empty() || key.len() > 246 {
            return Err(Failure::InvalidInput(
                "Key must contain 1 to 246 bytes".into(),
            ));
        }
        let rounds = args.get(1).and_then(|a| a.as_usize()).unwrap_or(20);

        let iv = &input[..10];
        let ciphertext = &input[10..];

        let plaintext = ciphersaber2_crypt(iv, &key, rounds, ciphertext);
        Ok(plaintext)
    }
}

/// RC4-based CipherSaber2 encrypt/decrypt (symmetric).
pub(crate) fn ciphersaber2_crypt(iv: &[u8], key: &[u8], rounds: usize, data: &[u8]) -> Vec<u8> {
    let combined: Vec<u8> = key.iter().chain(iv.iter()).copied().collect();
    let combined_len = combined.len();

    let mut state: Vec<u8> = (0u8..=255).collect();
    let mut j: usize = 0;

    for _ in 0..rounds {
        for k in 0usize..256 {
            j = (j + state[k] as usize + combined[k % combined_len] as usize) % 256;
            state.swap(k, j);
        }
    }

    let mut i: usize = 0;
    j = 0;
    let mut output = Vec::with_capacity(data.len());

    for &byte in data {
        i = (i + 1) % 256;
        j = (j + state[i] as usize) % 256;
        state.swap(i, j);
        let n = (state[i] as usize + state[j] as usize) % 256;
        output.push(state[n] ^ byte);
    }

    output
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    #[schemars(range(min = 1, max = 1000))]
    rounds: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            rounds: 20,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=1000).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 1..1000"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("ciphersaber2_decrypt", self, data, max, |input, args| {
            CipherSaber2Decrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ciphersaber2_decrypt",4750,super::Bytes,super::Bytes).with_metadata(info!("crypto","Read legacy CipherSaber2 bytes with a ten-byte IV prefix.",["互操作"],"6f6d0babf3aa6719031530edb677ca74e0089dd0e7b8854356bb1448e37cdbefe7f3a84f4f5fb3fd","hex")).with_sample_args("{\"key\":\"asdfg\",\"rounds\":1}")}
