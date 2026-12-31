// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RC6 Encrypt operation.
 * -----------------------------------------------------------------------------
 */

use num_bigint::{BigInt, Sign};
use num_traits::{One, ToPrimitive, Zero};

use super::{Failure, Param};

/// RC6 Encrypt operation
struct RC6Encrypt;

impl RC6Encrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_arg = args
            .first()
            .ok_or(Failure::InvalidInput("Missing Key".to_string()))?;
        let iv_arg = args
            .get(1)
            .ok_or(Failure::InvalidInput("Missing IV".to_string()))?;
        let mode = args.get(2).and_then(|a| a.as_str()).unwrap_or("CBC");
        let input_type = args.get(3).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_type = args.get(4).and_then(|a| a.as_str()).unwrap_or("Hex");
        let padding = args.get(5).and_then(|a| a.as_str()).unwrap_or("PKCS5");
        let word_size = args.get(6).and_then(|a| a.as_i64()).unwrap_or(32) as usize;
        let rounds = args.get(7).and_then(|a| a.as_i64()).unwrap_or(20) as usize;

        if !(8..=256).contains(&word_size) || word_size % 8 != 0 {
            return Err(Failure::InvalidInput(format!(
                "Invalid word size: {}. Must be a multiple of 8 between 8 and 256.",
                word_size
            )));
        }

        if !(1..=255).contains(&rounds) {
            return Err(Failure::InvalidInput(format!(
                "Invalid number of rounds: {}. Must be between 1 and 255.",
                rounds
            )));
        }

        let key = super::key_bytes(key_arg)?;
        let iv = super::key_bytes(iv_arg)?;
        let input_bytes = if input_type == "Hex" {
            hex::decode(
                String::from_utf8_lossy(&input)
                    .replace(" ", "")
                    .replace("\n", ""),
            )
            .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?
        } else {
            input
        };

        let block_size = 4 * (word_size / 8);
        let actual_iv = if iv.is_empty() {
            vec![0u8; block_size]
        } else if iv.len() != block_size && mode != "ECB" {
            return Err(Failure::InvalidInput(format!(
                "Invalid IV length: {} bytes. RC6-{} uses an IV length of {} bytes.",
                iv.len(),
                word_size,
                block_size
            )));
        } else {
            iv
        };

        let rc6 = RC6::new(&key, rounds, word_size);
        let mut padded_input = input_bytes;
        if mode == "ECB" || mode == "CBC" {
            padded_input = apply_padding(&padded_input, padding, block_size)?;
        }

        let mut output = Vec::new();
        match mode {
            "ECB" => {
                for chunk in padded_input.chunks(block_size) {
                    output.extend(rc6.encrypt_block(chunk));
                }
            }
            "CBC" => {
                let mut prev_block = actual_iv;
                for chunk in padded_input.chunks(block_size) {
                    let mut block = vec![0u8; block_size];
                    for i in 0..block_size {
                        block[i] = chunk[i] ^ prev_block[i];
                    }
                    let encrypted = rc6.encrypt_block(&block);
                    output.extend(&encrypted);
                    prev_block = encrypted;
                }
            }
            "CFB" => {
                let mut prev_block = actual_iv;
                for chunk in padded_input.chunks(block_size) {
                    let encrypted = rc6.encrypt_block(&prev_block);
                    let mut block = vec![0u8; chunk.len()];
                    for i in 0..chunk.len() {
                        block[i] = chunk[i] ^ encrypted[i];
                    }
                    output.extend(&block);
                    if block.len() < block_size {
                        let mut next_iv = block;
                        next_iv.extend(vec![0u8; block_size - next_iv.len()]);
                        prev_block = next_iv;
                    } else {
                        prev_block = block;
                    }
                }
            }
            "OFB" => {
                let mut iv_block = actual_iv;
                for chunk in padded_input.chunks(block_size) {
                    iv_block = rc6.encrypt_block(&iv_block);
                    for i in 0..chunk.len() {
                        output.push(chunk[i] ^ iv_block[i]);
                    }
                }
            }
            "CTR" => {
                let mut counter = actual_iv;
                for chunk in padded_input.chunks(block_size) {
                    let encrypted = rc6.encrypt_block(&counter);
                    for i in 0..chunk.len() {
                        output.push(chunk[i] ^ encrypted[i]);
                    }
                    increment_counter(&mut counter);
                }
            }
            _ => return Err(Failure::InvalidInput(format!("Unsupported mode: {}", mode))),
        }

        if output_type == "Hex" {
            Ok(hex::encode(output).into_bytes())
        } else {
            Ok(output)
        }
    }
}

fn apply_padding(input: &[u8], padding: &str, block_size: usize) -> Result<Vec<u8>, Failure> {
    let mut padded = input.to_vec();
    let pad_len = block_size - (input.len() % block_size);
    match padding {
        "PKCS5" | "PKCS7" => {
            let n = if pad_len == 0 { block_size } else { pad_len };
            for _ in 0..n {
                padded.push(n as u8);
            }
        }
        "ZERO" => {
            if pad_len < block_size {
                padded.resize(padded.len() + pad_len, 0);
            }
        }
        "BIT" => {
            padded.push(0x80);
            let n = if pad_len == 0 {
                block_size - 1
            } else {
                pad_len - 1
            };
            padded.resize(padded.len() + n, 0);
        }
        "NoPadding" => {
            if !input.len().is_multiple_of(block_size) {
                return Err(Failure::InvalidInput(
                    "No padding requested but input is not block aligned".to_string(),
                ));
            }
        }
        "RANDOM" => {
            if pad_len < block_size {
                for _ in 0..pad_len {
                    padded.push(rand::random::<u8>());
                }
            }
        }
        _ => {
            return Err(Failure::InvalidInput(format!(
                "Unsupported padding: {}",
                padding
            )));
        }
    }
    Ok(padded)
}

fn increment_counter(counter: &mut [u8]) {
    for byte in counter.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

struct RC6 {
    s: Vec<BigInt>,
    rounds: usize,
    w: usize,
    mask: BigInt,
    lgw: u32,
    lg_mask: BigInt,
}

impl RC6 {
    fn new(key: &[u8], rounds: usize, w: usize) -> Self {
        let p_256 = BigInt::from_bytes_be(
            Sign::Plus,
            &hex::decode("b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef")
                .unwrap(),
        );
        let q_256 = BigInt::from_bytes_be(
            Sign::Plus,
            &hex::decode("9e3779b97f4a7c15f39cc0605cedc8341082276bf3a27251f86c6a11d0c18e95")
                .unwrap(),
        );

        let p = (p_256 >> (256 - w)) | BigInt::one();
        let q = (q_256 >> (256 - w)) | BigInt::one();

        let mask = (BigInt::one() << w) - BigInt::one();
        let lgw = (w as f64).log2().floor() as u32;
        let lg_mask = (BigInt::one() << lgw) - BigInt::one();

        let bytes_per_word = w / 8;
        let b = key.len();
        let c = std::cmp::max(b.div_ceil(bytes_per_word), 1);

        let mut padded_key = key.to_vec();
        while padded_key.len() < c * bytes_per_word {
            padded_key.push(0);
        }

        let mut l = Vec::new();
        for i in (0..padded_key.len()).step_by(bytes_per_word) {
            let mut word = BigInt::zero();
            for j in 0..bytes_per_word {
                word |= BigInt::from(padded_key[i + j]) << (j * 8);
            }
            l.push(word);
        }

        let t = 2 * rounds + 4;
        let mut s = vec![BigInt::zero(); t];
        s[0] = p;
        for i in 1..t {
            s[i] = (&s[i - 1] + &q) & &mask;
        }

        let mut a = BigInt::zero();
        let mut b_val = BigInt::zero();
        let mut i = 0;
        let mut j = 0;
        let v = 3 * std::cmp::max(c, t);

        for _ in 0..v {
            s[i] = rol(
                &((&s[i] + &a + &b_val) & &mask),
                &BigInt::from(3u8),
                w,
                &lg_mask,
                &mask,
            );
            a = s[i].clone();
            l[j] = rol(
                &((&l[j] + &a + &b_val) & &mask),
                &(&a + &b_val),
                w,
                &lg_mask,
                &mask,
            );
            b_val = l[j].clone();
            i = (i + 1) % t;
            j = (j + 1) % c;
        }

        RC6 {
            s,
            rounds,
            w,
            mask,
            lgw,
            lg_mask,
        }
    }

    fn encrypt_block(&self, block: &[u8]) -> Vec<u8> {
        let bytes_per_word = self.w / 8;
        let mut words = Vec::new();
        for i in (0..block.len()).step_by(bytes_per_word) {
            let mut word = BigInt::zero();
            for j in 0..bytes_per_word {
                word |= BigInt::from(block[i + j]) << (j * 8);
            }
            words.push(word);
        }

        let mut a = words[0].clone();
        let mut b = words[1].clone();
        let mut c = words[2].clone();
        let mut d = words[3].clone();

        b = (&b + &self.s[0]) & &self.mask;
        d = (&d + &self.s[1]) & &self.mask;

        for i in 1..=self.rounds {
            let t = rol(
                &((&b * (&(&b << 1) + BigInt::one())) & &self.mask),
                &BigInt::from(self.lgw),
                self.w,
                &self.lg_mask,
                &self.mask,
            );
            let u = rol(
                &((&d * (&(&d << 1) + BigInt::one())) & &self.mask),
                &BigInt::from(self.lgw),
                self.w,
                &self.lg_mask,
                &self.mask,
            );
            a = (rol(&(a ^ &t), &u, self.w, &self.lg_mask, &self.mask) + &self.s[2 * i])
                & &self.mask;
            c = (rol(&(c ^ &u), &t, self.w, &self.lg_mask, &self.mask) + &self.s[2 * i + 1])
                & &self.mask;

            let temp = a;
            a = b;
            b = c;
            c = d;
            d = temp;
        }

        a = (&a + &self.s[2 * self.rounds + 2]) & &self.mask;
        c = (&c + &self.s[2 * self.rounds + 3]) & &self.mask;

        let mut output = Vec::new();
        for word in &[a, b, c, d] {
            for j in 0..bytes_per_word {
                output.push(((word >> (j * 8)) & BigInt::from(0xFFu8)).to_u8().unwrap());
            }
        }
        output
    }

    #[allow(dead_code)]
    pub fn decrypt_block(&self, block: &[u8]) -> Vec<u8> {
        let bytes_per_word = self.w / 8;
        let mut words = Vec::new();
        for i in (0..block.len()).step_by(bytes_per_word) {
            let mut word = BigInt::zero();
            for j in 0..bytes_per_word {
                word |= BigInt::from(block[i + j]) << (j * 8);
            }
            words.push(word);
        }

        let mut a = words[0].clone();
        let mut b = words[1].clone();
        let mut c = words[2].clone();
        let mut d = words[3].clone();

        c = (&c - &self.s[2 * self.rounds + 3] + (&BigInt::one() << self.w)) & &self.mask;
        a = (&a - &self.s[2 * self.rounds + 2] + (&BigInt::one() << self.w)) & &self.mask;

        for i in (1..=self.rounds).rev() {
            let temp = d;
            d = c;
            c = b;
            b = a;
            a = temp;

            let u = rol(
                &((&d * (&(&d << 1) + BigInt::one())) & &self.mask),
                &BigInt::from(self.lgw),
                self.w,
                &self.lg_mask,
                &self.mask,
            );
            let t = rol(
                &((&b * (&(&b << 1) + BigInt::one())) & &self.mask),
                &BigInt::from(self.lgw),
                self.w,
                &self.lg_mask,
                &self.mask,
            );

            c = (ror(
                &((&c - &self.s[2 * i + 1] + (&BigInt::one() << self.w)) & &self.mask),
                &t,
                self.w,
                &self.lg_mask,
                &self.mask,
            )) ^ &u;
            a = (ror(
                &((&a - &self.s[2 * i] + (&BigInt::one() << self.w)) & &self.mask),
                &u,
                self.w,
                &self.lg_mask,
                &self.mask,
            )) ^ &t;
        }

        d = (&d - &self.s[1] + (&BigInt::one() << self.w)) & &self.mask;
        b = (&b - &self.s[0] + (&BigInt::one() << self.w)) & &self.mask;

        let mut output = Vec::new();
        for word in &[a, b, c, d] {
            for j in 0..bytes_per_word {
                output.push(((word >> (j * 8)) & BigInt::from(0xFFu8)).to_u8().unwrap());
            }
        }
        output
    }
}

fn rol(x: &BigInt, n: &BigInt, w: usize, lg_mask: &BigInt, mask: &BigInt) -> BigInt {
    let shift = (n & lg_mask).to_usize().unwrap() % w;
    ((x << shift) | (x >> (w - shift))) & mask
}

#[allow(dead_code)]
fn ror(x: &BigInt, n: &BigInt, w: usize, lg_mask: &BigInt, mask: &BigInt) -> BigInt {
    let shift = (n & lg_mask).to_usize().unwrap() % w;
    ((x >> shift) | (x << (w - shift))) & mask
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "CBC")]
    V0,
    #[serde(rename = "ECB")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputChoice {
    #[serde(rename = "Hex")]
    V0,
    #[serde(rename = "Raw")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum PaddingChoice {
    #[serde(rename = "PKCS5")]
    V0,
    #[serde(rename = "NoPadding")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    iv: String,
    mode: ModeChoice,
    input: InputChoice,
    output: OutputChoice,
    padding: PaddingChoice,
    #[schemars(range(min = 32, max = 32))]
    word_size: i64,
    #[schemars(range(min = 20, max = 20))]
    rounds: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            iv: "".into(),
            mode: ModeChoice::V0,
            input: InputChoice::V0,
            output: OutputChoice::V0,
            padding: PaddingChoice::V0,
            word_size: 32,
            rounds: 20,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(32..=32).contains(&self.word_size) {
            return Err(super::invalid("word_size outside 32..32"));
        }
        if !(20..=20).contains(&self.rounds) {
            return Err(super::invalid("rounds outside 20..20"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rc6_encrypt", self, data, max, |input, args| {
            RC6Encrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rc6_encrypt",4210,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply RC6 Encrypt to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef\",\"iv\":\"abcdef0123456789\"}")}
