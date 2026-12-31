// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate all checksums operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Generate all checksums operation
struct GenerateAllChecksums;

impl GenerateAllChecksums {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let length_arg = args.first().and_then(|v| v.as_str()).unwrap_or("All");
        let include_names = args.get(1).and_then(|v| v.as_bool()).unwrap_or(true);

        let mut output = String::new();

        let checksums = [
            ("Adler-32", "adler32_checksum"),
            ("Fletcher-8", "fletcher8_checksum"),
            ("Fletcher-16", "fletcher16_checksum"),
            ("Fletcher-32", "fletcher32_checksum"),
            ("Fletcher-64", "fletcher64_checksum"),
        ];
        for (name, op) in checksums {
            if length_arg == "All" || length_arg == extract_length_from_name(name) {
                let val_bytes = super::local(op, input.clone())?;
                let val = String::from_utf8_lossy(&val_bytes);

                if include_names {
                    let padding = 25_usize.saturating_sub(name.len());
                    output.push_str(&format!(
                        "{}: {}{}\n",
                        name,
                        " ".repeat(padding.saturating_sub(1)),
                        val
                    ));
                } else {
                    output.push_str(&format!("{}\n", val));
                }
            }
        }

        Ok(output.into_bytes())
    }
}

fn extract_length_from_name(name: &str) -> String {
    // Basic extraction, e.g. "CRC-32/BZIP2" -> "32"
    if let Some(dash_idx) = name.find('-') {
        let rest = &name[dash_idx + 1..];
        if let Some(slash_idx) = rest.find('/') {
            rest[..slash_idx].to_string()
        } else {
            rest.to_string()
        }
    } else {
        // e.g. Fletcher-8 -> "8"
        if name.starts_with("Fletcher-") || name.starts_with("Adler-") {
            let parts: Vec<&str> = name.split('-').collect();
            if parts.len() == 2 {
                return parts[1].to_string();
            }
        }
        "".to_string()
    }
}

#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum LengthBitsChoice {
    #[serde(rename = "All")]
    V0,
    #[serde(rename = "8")]
    V1,
    #[serde(rename = "16")]
    V2,
    #[serde(rename = "32")]
    V3,
    #[serde(rename = "64")]
    V4,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    length_bits: LengthBitsChoice,
    include_names: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            length_bits: LengthBitsChoice::V0,
            include_names: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_all_checksums", self, data, max, |input, args| {
            GenerateAllChecksums.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_all_checksums",3760,super::Bytes,super::Text).with_metadata(info!("analysis","List local Fletcher and Adler checksums.",["分析"],"ABC","text"))}
