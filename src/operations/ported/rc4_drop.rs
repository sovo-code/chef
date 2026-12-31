// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the RC4 Drop operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// RC4 Drop stream cipher operation.
///
/// RC4-drop defends against the Fluhrer-Mantin-Shamir attack by discarding
/// the first N dwords (N*4 bytes) of the keystream before encrypting.
struct RC4Drop;

/// Perform RC4-drop with the specified number of bytes to discard.
fn rc4_drop_crypt(key: &[u8], data: &[u8], drop_bytes: usize) -> Vec<u8> {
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

    // PRGA - discard first drop_bytes bytes
    let mut i: usize = 0;
    let mut j: usize = 0;
    for _ in 0..drop_bytes {
        i = (i + 1) % 256;
        j = (j + s[i] as usize) % 256;
        s.swap(i, j);
    }

    // Encrypt data
    let mut output = Vec::with_capacity(data.len());
    for &byte in data {
        i = (i + 1) % 256;
        j = (j + s[i] as usize) % 256;
        s.swap(i, j);
        let k = s[(s[i] as usize + s[j] as usize) % 256];
        output.push(byte ^ k);
    }
    output
}

impl RC4Drop {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let key_str = args.first().and_then(|a| a.as_str()).unwrap_or("");
        let input_fmt = args.get(1).and_then(|a| a.as_str()).unwrap_or("Raw");
        let output_fmt = args.get(2).and_then(|a| a.as_str()).unwrap_or("Hex");
        let drop_dwords = args
            .get(3)
            .and_then(|a| a.as_usize())
            .or_else(|| {
                args.get(3)
                    .and_then(|a| a.as_str())
                    .and_then(|s| s.parse().ok())
            })
            .unwrap_or(192usize);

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

        // CryptoJS RC4Drop counts dwords (4 bytes each)
        let drop_bytes = drop_dwords * 4;
        if key_bytes.is_empty() {
            return Err(Failure::InvalidInput("Empty key".into()));
        }
        let result = rc4_drop_crypt(&key_bytes, &data, drop_bytes);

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
    #[schemars(range(min = 0, max = 65536))]
    number_of_dwords_to_drop: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            key: "".into(),
            input_format: InputFormatChoice::V0,
            output_format: OutputFormatChoice::V1,
            number_of_dwords_to_drop: 192,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=65536).contains(&self.number_of_dwords_to_drop) {
            return Err(super::invalid("number_of_dwords_to_drop outside 0..65536"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("rc4_drop", self, data, max, |input, args| {
            RC4Drop.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("rc4_drop",4120,super::Bytes,super::Bytes).with_metadata(info!("crypto","Apply RC4 Drop to local input.",["互操作"],"ABC","text")).with_sample_args("{\"key\":\"0123456789abcdef\"}")}
