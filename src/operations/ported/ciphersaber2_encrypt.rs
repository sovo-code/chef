// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the CipherSaber2 Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use rand::RngCore;

use super::{Failure, Param, ciphersaber2_decrypt::ciphersaber2_crypt};

/// CipherSaber2 Encrypt operation
struct CipherSaber2Encrypt;

impl CipherSaber2Encrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key = super::key_bytes(&args[0])?;
        if key.is_empty() || key.len() > 246 {
            return Err(Failure::InvalidInput(
                "Key must contain 1 to 246 bytes".into(),
            ));
        }
        let rounds = args.get(1).and_then(|a| a.as_usize()).unwrap_or(20);

        // Generate a random 10-byte IV
        let mut iv = [0u8; 10];
        rand::thread_rng().fill_bytes(&mut iv);

        Ok(encrypt_with_iv(&input, &key, rounds, iv))
    }
}

fn encrypt_with_iv(input: &[u8], key: &[u8], rounds: usize, iv: [u8; 10]) -> Vec<u8> {
    let ciphertext = ciphersaber2_crypt(&iv, key, rounds, input);
    let mut output = Vec::with_capacity(10 + ciphertext.len());
    output.extend_from_slice(&iv);
    output.extend_from_slice(&ciphertext);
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
        super::apply("ciphersaber2_encrypt", self, data, max, |input, args| {
            CipherSaber2Encrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ciphersaber2_encrypt",4760,super::Bytes,super::Bytes).with_metadata(info!("crypto","Encode legacy CipherSaber2 data with a random ten-byte IV.",["互操作"],"Hello","text")).with_sample_args("{\"key\":\"asdfg\",\"rounds\":1}").variable_output()}
