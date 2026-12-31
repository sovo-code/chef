// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the LS47 Decrypt operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// LS47 Decrypt operation
struct LS47Decrypt;

const ALPHABET: &str = "_abcdefghijklmnopqrstuvwxyz.0123456789,-+*/:?!'()";

impl LS47Decrypt {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let password = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let padding_size = args.get(1).and_then(|v| v.as_usize()).unwrap_or(10);

        let input_str = String::from_utf8_lossy(&input);
        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let key = self.derive_key(password)?;
        let decrypted = self.decrypt(&key, &input_str)?;

        if decrypted.len() <= padding_size {
            return Ok(Vec::new());
        }

        Ok(decrypted.as_bytes()[padding_size..].to_vec())
    }
}

impl LS47Decrypt {
    fn rotate_down(&self, key: &str, col: usize, n: usize) -> String {
        let chars: Vec<char> = key.chars().collect();
        let mut rows: Vec<Vec<char>> = chars.chunks(7).map(|c| c.to_vec()).collect();
        let shift = (7 - n % 7) % 7;

        let mut mid = Vec::with_capacity(7);
        for row in &rows {
            mid.push(row[col]);
        }

        let mut new_mid = [' '; 7];
        for i in 0..7 {
            new_mid[i] = mid[(i + shift) % 7];
        }

        for r in 0..7 {
            rows[r][col] = new_mid[r];
        }

        rows.into_iter().flatten().collect()
    }

    fn rotate_right(&self, key: &str, row: usize, n: usize) -> String {
        let mut chars: Vec<char> = key.chars().collect();
        let shift = (7 - n % 7) % 7;
        let start = row * 7;
        let mid = chars[start..start + 7].to_vec();

        for i in 0..7 {
            chars[start + i] = mid[(i + shift) % 7];
        }
        chars.into_iter().collect()
    }

    fn find_pos(&self, key: &str, c: char) -> Result<(usize, usize), Failure> {
        key.find(c)
            .map(|idx| (idx / 7, idx % 7))
            .ok_or_else(|| Failure::ProcessingError(format!("Character {} not in key", c)))
    }

    fn find_ix(&self, c: char) -> Result<(usize, usize), Failure> {
        ALPHABET
            .find(c)
            .map(|idx| (idx / 7, idx % 7))
            .ok_or_else(|| Failure::ProcessingError(format!("Character {} not in LS47", c)))
    }

    fn add_pos(&self, a: (usize, usize), b: (usize, usize)) -> (usize, usize) {
        ((a.0 + b.0) % 7, (a.1 + b.1) % 7)
    }

    fn sub_pos(&self, a: (usize, usize), b: (usize, usize)) -> (usize, usize) {
        ((a.0 + 7 - b.0) % 7, (a.1 + 7 - b.1) % 7)
    }

    fn derive_key(&self, password: &str) -> Result<String, Failure> {
        let mut k = ALPHABET.to_string();
        let mut i = 0;
        for c in password.chars() {
            let (row, col) = self.find_ix(c)?;
            k = self.rotate_right(&k, i, col);
            k = self.rotate_down(&k, i, row);
            i = (i + 1) % 7;
        }
        Ok(k)
    }

    fn decrypt(&self, key: &str, ciphertext: &str) -> Result<String, Failure> {
        let mut k = key.to_string();
        let mut mp = (0, 0);
        let mut plaintext = String::new();

        for c in ciphertext.chars() {
            let cp = self.find_pos(&k, c)?;
            let mix_char = k
                .chars()
                .nth(mp.0 * 7 + mp.1)
                .ok_or_else(|| Failure::ProcessingError("Invalid mix pos".to_string()))?;
            let mix = self.find_ix(mix_char)?;
            let pp = self.sub_pos(cp, mix);
            let p = k
                .chars()
                .nth(pp.0 * 7 + pp.1)
                .ok_or_else(|| Failure::ProcessingError("Invalid p pos".to_string()))?;
            plaintext.push(p);

            k = self.rotate_right(&k, pp.0, 1);
            let cp_new = self.find_pos(&k, c)?;
            k = self.rotate_down(&k, cp_new.1, 1);

            let ix_c = self.find_ix(c)?;
            mp = self.add_pos(mp, ix_c);
        }
        Ok(plaintext)
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    password: String,
    #[schemars(range(min = 0, max = 256))]
    padding: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            password: "".into(),
            padding: 10,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=256).contains(&self.padding) {
            return Err(super::invalid("padding outside 0..256"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("ls47_decrypt", self, data, max, |input, args| {
            LS47Decrypt.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("ls47_decrypt",4330,super::Bytes,super::Text).with_metadata(info!("crypto","Apply LS47 Decrypt to local input.",["互操作"],"uw1?3x!.","text")).with_sample_args("{\"password\":\"example\",\"padding\":0}")}
