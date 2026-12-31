// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the PHP Deserialize operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// PHP Deserialize operation
struct PHPDeserialize;

impl PHPDeserialize {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let input_str = String::from_utf8_lossy(&input);
        if input_str.is_empty() {
            return Ok(Vec::new());
        }

        let valid_json = if let Some(arg) = args.first() {
            arg.as_bool().unwrap_or(true)
        } else {
            true
        };

        let mut parser = PHPParser::new(&input_str, valid_json);
        let result = parser.parse(0)?;
        Ok(result.into_bytes())
    }
}

struct PHPParser<'a> {
    input: &'a str,
    offset: usize,
    valid_json: bool,
}

impl<'a> PHPParser<'a> {
    fn new(input: &'a str, valid_json: bool) -> Self {
        Self {
            input,
            offset: 0,
            valid_json,
        }
    }

    fn read(&mut self, length: usize) -> Result<&'a str, Failure> {
        if self.offset.saturating_add(length) > self.input.len() {
            return Err(Failure::ProcessingError("End of input reached".to_string()));
        }
        let start = self.offset;
        self.offset += length;
        // The serialized length counts bytes, but `input` is a `&str`: slicing
        // it at a byte offset that falls inside a multi-byte character
        // panicked on attacker-controlled input (four 0xFF bytes were enough,
        // arriving as replacement characters). Report it instead.
        self.input.get(start..self.offset).ok_or_else(|| {
            Failure::InvalidInput(format!(
                "declared length {length} does not end on a character boundary at offset {start}"
            ))
        })
    }

    #[allow(dead_code)]
    fn peek(&self) -> Option<char> {
        self.input[self.offset..].chars().next()
    }

    fn read_until(&mut self, until: char) -> Result<String, Failure> {
        let mut result = String::new();
        for c in self.input[self.offset..].chars() {
            self.offset += c.len_utf8();
            if c == until {
                return Ok(result);
            }
            result.push(c);
        }
        Err(Failure::ProcessingError(format!(
            "Expected '{}' not found",
            until
        )))
    }

    fn expect(&mut self, expected: &str) -> Result<(), Failure> {
        let actual = self.read(expected.len())?;
        if actual != expected {
            return Err(Failure::ProcessingError(format!(
                "Expected '{}', found '{}'",
                expected, actual
            )));
        }
        Ok(())
    }

    fn parse(&mut self, depth: u8) -> Result<String, Failure> {
        if depth > 48 {
            return Err(Failure::InvalidInput("Nesting limit".into()));
        }
        let kind = self.read(1)?.to_lowercase();
        match kind.as_str() {
            "n" => {
                self.expect(";")?;
                Ok("null".to_string())
            }
            "i" | "d" | "b" => {
                self.expect(":")?;
                let data = self.read_until(';')?;
                if kind == "b" {
                    Ok(if data == "0" {
                        "false".to_string()
                    } else {
                        "true".to_string()
                    })
                } else {
                    Ok(data)
                }
            }
            "a" => {
                self.expect(":")?;
                let items_count = self
                    .read_until(':')?
                    .parse::<usize>()
                    .map_err(|_| Failure::ProcessingError("Invalid array length".to_string()))?;
                self.expect("{")?;
                let mut elements = Vec::new();
                for _ in 0..items_count {
                    let key = self.parse(depth + 1)?;
                    let value = self.parse(depth + 1)?;

                    if self.valid_json {
                        // In valid JSON, keys must be strings.
                        // If the key is already a string (e.g. "a"), it will be returned as "\"a\"" by parse().
                        // If it's an integer (e.g. 10), it will be returned as "10".
                        if !key.starts_with('"') {
                            elements.push(format!("\"{}\": {}", key, value));
                        } else {
                            elements.push(format!("{}: {}", key, value));
                        }
                    } else {
                        elements.push(format!("{}: {}", key, value));
                    }
                }
                self.expect("}")?;
                Ok(format!("{{{}}}", elements.join(",")))
            }
            "s" => {
                self.expect(":")?;
                let length = self
                    .read_until(':')?
                    .parse::<usize>()
                    .map_err(|_| Failure::ProcessingError("Invalid string length".to_string()))?;
                self.expect("\"")?;
                let value = self.read(length)?;
                self.expect("\";")?;
                if self.valid_json {
                    Ok(format!(
                        "\"{}\"",
                        value.replace('\\', "\\\\").replace('"', "\\\"")
                    ))
                } else {
                    Ok(format!("\"{}\"", value))
                }
            }
            _ => Err(Failure::ProcessingError(format!("Unknown type: {}", kind))),
        }
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    output_valid_json: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            output_valid_json: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("php_deserialize", self, data, max, |input, args| {
            PHPDeserialize.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("php_deserialize",3250,super::Text,super::Text).with_metadata(info!("format","Apply PHP Deserialize to local input.",["格式"],"s:3:\"abc\";","text"))}
