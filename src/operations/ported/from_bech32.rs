// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the From Bech32 operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// From Bech32 operation
struct FromBech32;

impl FromBech32 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input).trim().to_string();

        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let encoding_arg = args
            .first()
            .and_then(|v| v.as_str())
            .unwrap_or("Auto-detect");
        let output_format = args.get(1).and_then(|v| v.as_str()).unwrap_or("Raw");

        let decoded = decode_bech32(
            &input_str,
            encoding_arg,
            output_format == "Bitcoin scriptPubKey",
        )?;

        match output_format {
            "Raw" => Ok(decoded.data),
            "Hex" => Ok(hex::encode(&decoded.data).into_bytes()),
            "Bitcoin scriptPubKey" => {
                if let Some(version) = decoded.witness_version {
                    let mut script = Vec::new();
                    let op_code = if version == 0 { 0x00 } else { 0x50 + version };
                    script.push(op_code);
                    // Witness program is the data minus the version byte
                    let witness_program = &decoded.data[1..];
                    script.push(witness_program.len() as u8);
                    script.extend_from_slice(witness_program);
                    Ok(hex::encode(script).into_bytes())
                } else {
                    Ok(hex::encode(&decoded.data).into_bytes())
                }
            }
            "HRP: Hex" => {
                let res = format!("{}: {}", decoded.hrp, hex::encode(&decoded.data));
                Ok(res.into_bytes())
            }
            "JSON" => {
                let json = serde_json::json!({
                    "hrp": decoded.hrp,
                    "encoding": decoded.encoding,
                    "data": hex::encode(&decoded.data)
                });
                Ok(serde_json::to_string_pretty(&json).unwrap().into_bytes())
            }
            _ => Ok(hex::encode(&decoded.data).into_bytes()),
        }
    }
}

struct Bech32Decoded {
    hrp: String,
    data: Vec<u8>,
    encoding: String,
    witness_version: Option<u8>,
}

const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn get_charset_rev(c: char) -> Option<u8> {
    CHARSET.iter().position(|&x| x == c as u8).map(|x| x as u8)
}

fn polymod(values: &[u8]) -> u32 {
    let mut chk: u32 = 1;
    let generator: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, &item) in generator.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= item;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut res = Vec::new();
    for c in hrp.chars() {
        res.push((c as u8) >> 5);
    }
    res.push(0);
    for c in hrp.chars() {
        res.push((c as u8) & 31);
    }
    res
}

fn verify_checksum(hrp: &str, data: &[u8], encoding: &str) -> bool {
    let constant = if encoding == "Bech32m" { 0x2bc830a3 } else { 1 };
    let mut combined = hrp_expand(hrp);
    combined.extend_from_slice(data);
    polymod(&combined) == constant
}

fn from_words(words: &[u8]) -> Result<Vec<u8>, Failure> {
    let mut value: u32 = 0;
    let mut bits: u32 = 0;
    let mut res = Vec::new();

    for &w in words {
        value = (value << 5) | (w as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            res.push(((value >> bits) & 0xff) as u8);
        }
    }

    if bits >= 5 {
        return Err(Failure::ProcessingError(
            "Invalid padding: too many bits remaining".to_string(),
        ));
    }
    if bits > 0 {
        let padding_value = (value << (8 - bits)) & 0xff;
        if padding_value != 0 {
            return Err(Failure::ProcessingError(
                "Invalid padding: non-zero bits in padding".to_string(),
            ));
        }
    }

    Ok(res)
}

fn decode_bech32(
    s: &str,
    encoding_pref: &str,
    prefer_script: bool,
) -> Result<Bech32Decoded, Failure> {
    if !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Failure::InvalidInput(
            "Bech32 requires printable ASCII".into(),
        ));
    }
    if s.len() > 90 {
        return Err(Failure::InvalidInput(
            "Invalid Bech32 string: exceeds maximum length of 90 characters".to_string(),
        ));
    }

    let has_upper = s.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = s.chars().any(|c| c.is_ascii_lowercase());
    if has_upper && has_lower {
        return Err(Failure::InvalidInput(
            "Invalid Bech32 string: mixed case is not allowed".to_string(),
        ));
    }

    let s = s.to_lowercase();
    let sep_index = s.rfind('1').ok_or_else(|| {
        Failure::InvalidInput("Invalid Bech32 string: no separator '1' found".to_string())
    })?;

    if sep_index == 0 {
        return Err(Failure::InvalidInput(
            "Invalid Bech32 string: Human-Readable Part (HRP) cannot be empty".to_string(),
        ));
    }

    if sep_index + 7 > s.len() {
        return Err(Failure::InvalidInput(
            "Invalid Bech32 string: data part is too short".to_string(),
        ));
    }

    let hrp = &s[..sep_index];
    let data_part = &s[sep_index + 1..];

    let mut data = Vec::new();
    for c in data_part.chars() {
        let val = get_charset_rev(c).ok_or_else(|| {
            Failure::InvalidInput(format!("Invalid character '{}' in Bech32 string", c))
        })?;
        data.push(val);
    }

    let used_encoding = match encoding_pref {
        "Bech32" => {
            if !verify_checksum(hrp, &data, "Bech32") {
                return Err(Failure::ProcessingError(
                    "Invalid Bech32 checksum".to_string(),
                ));
            }
            "Bech32"
        }
        "Bech32m" => {
            if !verify_checksum(hrp, &data, "Bech32m") {
                return Err(Failure::ProcessingError(
                    "Invalid Bech32m checksum".to_string(),
                ));
            }
            "Bech32m"
        }
        _ => {
            if verify_checksum(hrp, &data, "Bech32") {
                "Bech32"
            } else if verify_checksum(hrp, &data, "Bech32m") {
                "Bech32m"
            } else {
                return Err(Failure::ProcessingError(
                    "Invalid Bech32/Bech32m string: checksum verification failed".to_string(),
                ));
            }
        }
    };

    let words = &data[..data.len() - 6];

    let segwit_hrps = ["bc", "tb", "ltc", "tltc", "bcrt"];
    let could_be_segwit = segwit_hrps.contains(&hrp) && !words.is_empty() && words[0] <= 16;

    let mut final_bytes;
    let mut witness_version = None;

    // A generic payload may also look like a versioned witness program.
    if could_be_segwit && (prefer_script || from_words(words).is_err()) {
        witness_version = Some(words[0]);
        let program_words = &words[1..];
        match from_words(program_words) {
            Ok(program_bytes) => {
                let valid_v0 = used_encoding == "Bech32"
                    && witness_version == Some(0)
                    && (program_bytes.len() == 20 || program_bytes.len() == 32);
                let valid_other = used_encoding == "Bech32m"
                    && witness_version != Some(0)
                    && program_bytes.len() >= 2
                    && program_bytes.len() <= 40;

                if valid_v0 || valid_other {
                    final_bytes = vec![words[0]];
                    final_bytes.extend(program_bytes);
                } else {
                    witness_version = None;
                    final_bytes = from_words(words)?;
                }
            }
            Err(_) => {
                witness_version = None;
                final_bytes = from_words(words)?;
            }
        }
    } else {
        final_bytes = from_words(words)?;
    }

    Ok(Bech32Decoded {
        hrp: hrp.to_string(),
        data: final_bytes,
        encoding: used_encoding.to_string(),
        witness_version,
    })
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EncodingChoice {
    #[serde(rename = "Auto-detect")]
    V0,
    #[serde(rename = "Bech32")]
    V1,
    #[serde(rename = "Bech32m")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputFormatChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
    #[serde(rename = "Bitcoin scriptPubKey")]
    V2,
    #[serde(rename = "HRP: Hex")]
    V3,
    #[serde(rename = "JSON")]
    V4,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    encoding: EncodingChoice,
    output_format: OutputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            encoding: EncodingChoice::V0,
            output_format: OutputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("from_bech32", self, data, max, |input, args| {
            FromBech32.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("from_bech32",3090,super::Text,super::Bytes).with_metadata(info!("encoding","Apply From Bech32 to local input.",["编码"],"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4","text"))}
