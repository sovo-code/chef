// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parse ASN.1 hex string operation.
 * -----------------------------------------------------------------------------
 */

use der::Tag;

use super::{Failure, Param};

/// Parse ASN.1 hex string operation
struct ParseASN1HexString;

impl ParseASN1HexString {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let hex_input = String::from_utf8_lossy(&input)
            .replace(|c: char| c.is_whitespace(), "")
            .to_lowercase();
        if hex_input.is_empty() {
            return Ok(Vec::new());
        }

        let der_bytes = hex::decode(&hex_input)
            .map_err(|_| Failure::InvalidInput("Invalid hex string".to_string()))?;

        let start_index = if let Some(arg) = args.first() {
            arg.as_usize().unwrap_or(0)
        } else {
            0
        };

        if start_index >= der_bytes.len() {
            return Err(Failure::InvalidInput(
                "Starting index out of bounds".to_string(),
            ));
        }

        let truncate_len = if let Some(arg) = args.get(1) {
            arg.as_usize().unwrap_or(32)
        } else {
            32
        };

        let mut output = String::new();
        dump_asn1(&der_bytes[start_index..], &mut output, 0, truncate_len)?;

        Ok(output.into_bytes())
    }
}

fn dump_asn1(
    bytes: &[u8],
    output: &mut String,
    depth: usize,
    truncate_len: usize,
) -> Result<(), Failure> {
    use der::{Decode, Header, Reader};
    if depth > 32 {
        return Err(Failure::InvalidInput("ASN.1 nesting limit".into()));
    }
    let mut reader = der::SliceReader::new(bytes)
        .map_err(|e| Failure::ProcessingError(format!("ASN.1 parse error: {}", e)))?;

    while !reader.is_finished() {
        let header = Header::decode(&mut reader)
            .map_err(|e| Failure::ProcessingError(format!("ASN.1 parse error: {}", e)))?;
        let tag = header.tag();
        let length = header.length();
        let value_bytes = reader
            .read_slice(length)
            .map_err(|e| Failure::ProcessingError(format!("ASN.1 parse error: {}", e)))?;

        let indent = "  ".repeat(depth);
        output.push_str(&format!("{}{}: ", indent, tag));

        if tag.is_constructed() {
            output.push('\n');
            dump_asn1(value_bytes, output, depth + 1, truncate_len)?;
        } else {
            match tag {
                Tag::Integer => {
                    output.push_str(&format!("{}\n", hex::encode(value_bytes)));
                }
                Tag::BitString => {
                    output.push_str(&format!("BIT STRING ({} bytes)\n", value_bytes.len()));
                }
                Tag::OctetString => {
                    if value_bytes.len() > truncate_len {
                        output.push_str(&format!(
                            "OCTET STRING ({} bytes, truncated): {}\n",
                            value_bytes.len(),
                            hex::encode(&value_bytes[..truncate_len])
                        ));
                    } else {
                        output.push_str(&format!(
                            "OCTET STRING ({} bytes): {}\n",
                            value_bytes.len(),
                            hex::encode(value_bytes)
                        ));
                    }
                }
                Tag::Null => {
                    output.push_str("NULL\n");
                }
                Tag::ObjectIdentifier => {
                    output.push_str(&format!("OID ({})\n", hex::encode(value_bytes)));
                }
                Tag::PrintableString | Tag::Utf8String | Tag::Ia5String => {
                    output.push_str(&format!("\"{}\"\n", String::from_utf8_lossy(value_bytes)));
                }
                _ => {
                    output.push_str(&format!(
                        "(raw {} bytes): {}\n",
                        value_bytes.len(),
                        hex::encode(value_bytes)
                    ));
                }
            }
        }
    }
    Ok(())
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 0, max = 1048576))]
    starting_index: i64,
    #[schemars(range(min = 0, max = 1048576))]
    truncate_octet_strings_longer_than: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            starting_index: 0,
            truncate_octet_strings_longer_than: 32,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=1048576).contains(&self.starting_index) {
            return Err(super::invalid("starting_index outside 0..1048576"));
        }
        if !(0..=1048576).contains(&self.truncate_octet_strings_longer_than) {
            return Err(super::invalid(
                "truncate_octet_strings_longer_than outside 0..1048576",
            ));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("parse_asn1_hex_string", self, data, max, |input, args| {
            ParseASN1HexString.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parse_asn1_hex_string",3600,super::Text,super::Text).with_metadata(info!("format","Apply Parse ASN.1 hex string to local input.",["格式"],"02012a","text"))}
