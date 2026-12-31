use crate::{
    engine::{Result, error, limit},
    registry::{
        Kind::{Bytes, String as Text},
        Operation, Registration,
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

macro_rules! info {
    ($category:literal, $description:literal, $tags:expr, $input:literal, $encoding:literal) => {
        crate::registry::Metadata {
            category: $category,
            description: $description,
            tags: &$tags,
            example: crate::registry::Example {
                variable_output: false,
                args: "{}",
                input: $input,
                encoding: $encoding,
            },
        }
    };
}
// Parameterless operations still use a closed object schema and accept [] in recipes.
macro_rules! simple_op {
    ($ty:ident, $name:literal,$meta:expr, $order:literal, $input:ident, $output:ident, $handler:expr) => {
        #[derive(Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        struct $ty {}
        inventory::submit! {Registration::new::<$ty>($name,$order,$input,$output).with_metadata($meta)}
        impl Operation for $ty {
            fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
                ($handler)(data, max)
            }
        }
    };
}
mod codecs;
mod compression;
mod extra;
mod formats;
mod hashes;
mod ported;
mod text;

fn check(max: usize, n: usize) -> Result<usize> {
    if n > max {
        Err(limit("output", max))
    } else {
        Ok(n)
    }
}

#[derive(Default, Deserialize, Serialize, JsonSchema)]
enum Alphabet {
    #[default]
    #[serde(rename = "A-Za-z0-9+/=")]
    Standard,
}

#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBase64 {
    alphabet: Alphabet,
}
inventory::submit! {Registration::new::<ToBase64>("to_base64",10,Bytes,Text).with_metadata(info!("encoding", "Encode bytes using padded Base64.", ["encode","编码"], "Hello", "text"))}
impl Operation for ToBase64 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        check(max, data.len().div_ceil(3).saturating_mul(4))?;
        Ok(STANDARD.encode(data).into_bytes())
    }
}

fn only_false<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    if bool::deserialize(d)? {
        Err(serde::de::Error::custom("strict=true is unsupported"))
    } else {
        Ok(false)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBase64 {
    alphabet: Alphabet,
    /// Filter characters outside the standard alphabet before decoding.
    remove_non_alphabet: bool,
    #[serde(deserialize_with = "only_false")]
    #[schemars(with="bool",extend("const"=false))]
    strict: bool,
}
inventory::submit! {Registration::new::<FromBase64>("from_base64",20,Bytes,Bytes).with_metadata(info!("encoding", "Decode standard Base64 to raw bytes.", ["decode","解码"], "SGVsbG8=", "text"))}
impl Operation for FromBase64 {
    fn apply(&self, mut data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        data.retain(|c| {
            if self.remove_non_alphabet {
                c.is_ascii_alphanumeric() || b"+/=".contains(c)
            } else {
                !c.is_ascii_whitespace()
            }
        });
        let padding = data
            .iter()
            .rev()
            .take(2)
            .take_while(|&&c| c == b'=')
            .count();
        check(max, (data.len() / 4 * 3).saturating_sub(padding))?;
        let decoded = STANDARD
            .decode(data)
            .map_err(|e| error("INVALID_INPUT", e))?;
        check(max, decoded.len())?;
        Ok(decoded)
    }
}

#[derive(Default, Deserialize, Serialize, JsonSchema)]
enum Delimiter {
    #[default]
    Space,
    Colon,
    None,
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToHex {
    delimiter: Delimiter,
    /// Insert a newline after this many bytes. Zero disables wrapping.
    #[serde(deserialize_with = "read_width")]
    #[schemars(with="usize", extend("maximum"=usize::MAX))]
    bytes_per_line: usize,
}
// JSON Schema considers 2, 2.0 and 2e0 to be the same integer.
fn read_width<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<usize, D::Error> {
    let number = serde_json::Number::deserialize(d)?;
    if let Some(n) = number.as_u64() {
        return usize::try_from(n).map_err(serde::de::Error::custom);
    }
    if let Some(n) = number.as_f64()
        && n.fract() == 0.0
        && n >= 0.0
        && n < 2f64.powi(usize::BITS as i32)
    {
        return Ok(n as usize);
    }
    Err(serde::de::Error::custom(
        "Expected a non-negative integer within the platform size limit",
    ))
}
inventory::submit! {Registration::new::<ToHex>("to_hex",30,Bytes,Text).with_metadata(info!("encoding", "Display bytes as hexadecimal pairs.", ["encode","十六进制","编码"], "Hi", "text"))}
impl Operation for ToHex {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        let sep = match self.delimiter {
            Delimiter::Space => " ",
            Delimiter::Colon => ":",
            Delimiter::None => "",
        };
        let width = self.bytes_per_line;
        use std::fmt::Write;
        let gaps = data.len().saturating_sub(1);
        let breaks = gaps.checked_div(width).unwrap_or(0);
        let size = data
            .len()
            .saturating_mul(2)
            .saturating_add(if sep.is_empty() { breaks } else { gaps });
        let mut out = String::with_capacity(check(max, size)?);
        for (i, b) in data.iter().enumerate() {
            if i > 0 {
                if width != 0 && i % width == 0 {
                    out.push('\n')
                } else {
                    out.push_str(sep)
                }
            }
            write!(out, "{b:02x}").unwrap();
        }
        Ok(out.into_bytes())
    }
}

#[derive(Default, Deserialize, Serialize, JsonSchema)]
enum InputDelimiter {
    #[default]
    Auto,
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromHex {
    delimiter: InputDelimiter,
}
inventory::submit! {Registration::new::<FromHex>("from_hex",40,Bytes,Bytes).with_metadata(info!("encoding", "Parse hexadecimal pairs, ignoring whitespace and colons.", ["decode","十六进制","解码"], "48 69", "text"))}
impl Operation for FromHex {
    fn apply(&self, mut data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        data.retain(|c| !c.is_ascii_whitespace() && *c != b':');
        check(max, data.len() / 2)?;
        hex::decode(data).map_err(|e| error("INVALID_INPUT", e))
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Utf8 {}
inventory::submit! {Registration::new::<Utf8>("utf8_decode",50,Bytes,Text).with_metadata(info!("encoding", "Validate UTF-8 bytes and return text.", ["unicode","decode","解码"], "你好", "text"))}
inventory::submit! {Registration::new::<Utf8>("utf8_encode",60,Text,Bytes).with_metadata(info!("encoding", "Convert Unicode text to UTF-8 bytes.", ["unicode","encode","编码"], "你好", "text"))}
impl Operation for Utf8 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        check(max, data.len())?;
        std::str::from_utf8(&data).map_err(|e| error("INVALID_INPUT", e))?;
        Ok(data)
    }
}
