// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RC4 operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// RC4 stream cipher operation.
///
/// RC4 (also known as ARC4) is a widely-used stream cipher designed by Ron Rivest.
/// This implementation applies KSA (Key Scheduling Algorithm) and PRGA (Pseudo-Random
/// Generation Algorithm) directly.
struct RC4;

/// Perform RC4 key setup and generate keystream XOR'd with plaintext.
fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    // KSA
    let mut s: [u8; 256] = [0u8; 256];
    for (i, item) in s.iter_mut().enumerate() {
        *item = i as u8;
    }
    let mut j: usize = 0;
    for i in 0..256usize {
        j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
        s.swap(i, j);
    }

    // PRGA
    let mut output = Vec::with_capacity(data.len());
    let mut i: usize = 0;
    let mut j: usize = 0;
    for &byte in data {
        i = (i + 1) % 256;
        j = (j + s[i] as usize) % 256;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) % 256];
        output.push(byte ^ k);
    }
    output
}

impl RC4 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let input_fmt = args.get(1).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_fmt = args.get(2).and_then(|a| a.as_str()).unwrap_or("Hex");

        if key_str.is_empty() {
            return Err(Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: "Key must not be empty".to_string(),
            });
        }

        let key_bytes: Vec<u8> = if let Some(hex_input) = key_str.strip_prefix("0x") {
            hex::decode(hex_input).map_err(|e| Failure::InvalidArgument {
                name: "Key".to_string(),
                reason: e.to_string(),
            })?
        } else {
            key_str.as_bytes().to_vec()
        };

        let data: Vec<u8> = match input_fmt {
            "Hex" => hex::decode(&input).map_err(|e| Failure::InvalidInput(e.to_string()))?,
            _ => input,
        };

        if key_bytes.is_empty() {
            return Err(Failure::InvalidInput("Empty key".into()));
        }
        let result = rc4_crypt(&key_bytes, &data);

        match output_fmt {
            "Hex" => Ok(hex::encode(&result).into_bytes()),
            _ => Ok(result),
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    key: String,
    input_format: InputFormatChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            input_format: InputFormatChoice::V0,
            output_format: OutputFormatChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rc4", self, data, max, |input, args| {
            RC4.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rc4",4110,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply RC4 to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef\"}")}
