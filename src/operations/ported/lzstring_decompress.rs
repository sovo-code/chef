// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the LZString Decompress operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// LZString Decompress operation
struct LZStringDecompress;

impl LZStringDecompress {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let format = args.first().and_then(|v| v.as_str()).unwrap_or("Standard");
        let input_str = String::from_utf8_lossy(&input);

        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let result = match format {
            "Standard" => decompress(&input_str),
            "Base64" => decompress_from_base64(&input_str),
            "UTF16" => decompress_from_utf16(&input_str),
            "EncodedURIComponent" => decompress_from_encoded_uri_component(&input_str),
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Compression Format".to_string(),
                    reason: format!("Unsupported format: {}", format),
                });
            }
        };

        match result {
            Some(s) => Ok(s.into_bytes()),
            None => Err(Failure::ProcessingError(
                "LZString decompression failed".to_string(),
            )),
        }
    }
}

fn decompress_from_base64(input: &str) -> Option<String> {
    let key_str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    let input = input.trim_end_matches('=');
    let values = input
        .chars()
        .map(|character| key_str.find(character).map(|position| position as u32))
        .collect::<Option<Vec<_>>>()?;
    decompress_generic(values.len(), 32, |index| values.get(index).copied())
}

fn decompress_from_utf16(input: &str) -> Option<String> {
    let values = input
        .chars()
        .map(|character| (character as u32).wrapping_sub(32))
        .collect::<Vec<_>>();
    decompress_generic(values.len(), 16384, |index| values.get(index).copied())
}

fn decompress_from_encoded_uri_component(input: &str) -> Option<String> {
    let input = input.replace(' ', "+");
    let key_str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-$";
    let values = input
        .chars()
        .map(|character| key_str.find(character).map(|position| position as u32))
        .collect::<Option<Vec<_>>>()?;
    decompress_generic(values.len(), 32, |index| values.get(index).copied())
}

fn decompress(input: &str) -> Option<String> {
    let values = input
        .chars()
        .map(|character| character as u32)
        .collect::<Vec<_>>();
    decompress_generic(values.len(), 32768, |index| values.get(index).copied())
}

fn decompress_generic<F>(length: usize, reset_value: u32, mut get_next_value: F) -> Option<String>
where
    F: FnMut(usize) -> Option<u32>,
{
    let mut dictionary: Vec<Vec<u16>> = Vec::new();
    for i in 0..3u16 {
        // Slots 0-2 are placeholders; upstream fills them with the indices
        // themselves and never emits them as text.
        dictionary.push(vec![i]);
    }

    let mut data_val = get_next_value(0).unwrap_or(0);
    let mut data_position = reset_value;
    let mut data_index = 1;

    let mut read_bits = |n: u32, val: &mut u32, pos: &mut u32, idx: &mut usize| -> u32 {
        let mut res = 0;
        let mut power = 1;
        for _ in 0..n {
            let bit = *val & *pos;
            *pos >>= 1;
            if *pos == 0 {
                *pos = reset_value;
                *val = get_next_value(*idx).unwrap_or(0);
                *idx += 1;
            }
            if bit > 0 {
                res |= power;
            }
            power <<= 1;
        }
        res
    };

    let bits = read_bits(2, &mut data_val, &mut data_position, &mut data_index);
    let first_c = match bits {
        0 => read_bits(8, &mut data_val, &mut data_position, &mut data_index),
        1 => read_bits(16, &mut data_val, &mut data_position, &mut data_index),
        2 => return Some(String::new()),
        _ => return None,
    };

    let first_unit = u16::try_from(first_c).ok()?;
    dictionary.push(vec![first_unit]);
    let mut w = vec![first_unit];
    let mut result: Vec<u16> = vec![first_unit];

    let mut enlarge_in = 4;
    let mut num_bits = 3;

    loop {
        if data_index > length + 2 {
            return String::from_utf16(&result).ok();
        }

        let cc = read_bits(num_bits, &mut data_val, &mut data_position, &mut data_index);
        let mut current_c = cc;

        match current_c {
            0 => {
                let val = read_bits(8, &mut data_val, &mut data_position, &mut data_index);
                dictionary.push(vec![u16::try_from(val).ok()?]);
                current_c = (dictionary.len() - 1) as u32;
                enlarge_in -= 1;
            }
            1 => {
                let val = read_bits(16, &mut data_val, &mut data_position, &mut data_index);
                dictionary.push(vec![u16::try_from(val).ok()?]);
                current_c = (dictionary.len() - 1) as u32;
                enlarge_in -= 1;
            }
            2 => return String::from_utf16(&result).ok(),
            _ => {}
        }

        if enlarge_in == 0 {
            enlarge_in = 2u32.pow(num_bits);
            num_bits += 1;
        }

        let entry = if (current_c as usize) < dictionary.len() {
            dictionary[current_c as usize].clone()
        } else if current_c == (dictionary.len()) as u32 {
            w.iter()
                .copied()
                .chain(std::iter::once(w[0]))
                .collect::<Vec<u16>>()
        } else {
            return None;
        };

        if result.len().saturating_add(entry.len()) > 64 * 1024 * 1024
            || dictionary.len() >= 1_048_576
        {
            return None;
        }
        result.extend_from_slice(&entry);
        dictionary.push(w.iter().copied().chain(std::iter::once(entry[0])).collect());
        enlarge_in -= 1;
        w = entry;

        if enlarge_in == 0 {
            enlarge_in = 2u32.pow(num_bits);
            num_bits += 1;
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum CompressionFormatChoice {
    #[serde(rename = "Standard")]
    V0,
    #[serde(rename = "Base64")]
    V1,
    #[serde(rename = "UTF16")]
    V2,
    #[serde(rename = "EncodedURIComponent")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    compression_format: CompressionFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            compression_format: CompressionFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("lzstring_decompress", self, data, max, |input, args| {
            LZStringDecompress.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("lzstring_decompress",3170,super::Text,super::Text).with_metadata(info!("compression","Decompresses data that was compressed with lz-string.",["压缩"],"օ〶惶䀀","text"))}
