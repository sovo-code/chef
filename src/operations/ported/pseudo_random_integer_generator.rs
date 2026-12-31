// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Pseudo-Random Integer Generator operation.
 * -----------------------------------------------------------------------------
 */

use rand::Rng;

use super::{Failure, Param};

/// Pseudo-Random Integer Generator operation
struct PseudoRandomIntegerGenerator;

impl PseudoRandomIntegerGenerator {
    fn transform(&self, _input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let num_ints = args.first().and_then(|a| a.as_usize()).unwrap_or(1);
        let min_val = args.get(1).and_then(|a| a.as_i64()).unwrap_or(0);
        let max_val = args.get(2).and_then(|a| a.as_i64()).unwrap_or(99);
        let delimiter = args.get(3).and_then(|a| a.as_str()).unwrap_or("Space");
        let output_type = args.get(4).and_then(|a| a.as_str()).unwrap_or("Decimal");

        if min_val > max_val {
            return Err(Failure::InvalidArgument {
                name: "Min Value".to_string(),
                reason: "Min cannot be larger than Max.".to_string(),
            });
        }

        let delim_str = match delimiter {
            "Space" => " ",
            "Comma" => ",",
            "Semi-colon" => ";",
            "Colon" => ":",
            "Line feed" => "\n",
            "CRLF" => "\r\n",
            "Tab" => "\t",
            "None" => "",
            _ => " ",
        };

        let mut rng = rand::thread_rng();
        if output_type == "Raw" {
            if min_val < 0 || max_val > 255 {
                return Err(Failure::InvalidInput(
                    "Raw values must fit in one byte".into(),
                ));
            }
            return Ok((0..num_ints)
                .map(|_| rng.gen_range(min_val..=max_val) as u8)
                .collect());
        }
        let mut output = Vec::new();

        for _ in 0..num_ints {
            let val: i64 = rng.gen_range(min_val..=max_val);
            let formatted = match output_type {
                "Hex" => format!("{:x}", val),
                "Decimal" => format!("{}", val),
                "Raw" => {
                    if let Some(c) = std::char::from_u32(val as u32) {
                        c.to_string()
                    } else {
                        if (0..=255).contains(&val) {
                            (val as u8 as char).to_string()
                        } else {
                            format!("{}", val)
                        }
                    }
                }
                _ => format!("{}", val),
            };
            output.push(formatted);
        }

        let result = if output_type == "Raw" {
            output.join("")
        } else {
            output.join(delim_str)
        };

        Ok(result.into_bytes())
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum DelimiterChoice {
    #[serde(rename = "Space")]
    V0,
    #[serde(rename = "Comma")]
    V1,
    #[serde(rename = "Semi-colon")]
    V2,
    #[serde(rename = "Colon")]
    V3,
    #[serde(rename = "Line feed")]
    V4,
    #[serde(rename = "CRLF")]
    V5,
    #[serde(rename = "Tab")]
    V6,
    #[serde(rename = "None")]
    V7,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum OutputChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
    #[serde(rename = "Decimal")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    #[schemars(range(min = 1, max = 4096))]
    number_of_integers: i64,
    #[schemars(range(min=-2147483647,max=2147483647))]
    min_value: i64,
    #[schemars(range(min=-2147483647,max=2147483647))]
    max_value: i64,
    delimiter: DelimiterChoice,
    output: OutputChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            number_of_integers: 1,
            min_value: 0,
            max_value: 99,
            delimiter: DelimiterChoice::V0,
            output: OutputChoice::V2,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=4096).contains(&self.number_of_integers) {
            return Err(super::invalid("number_of_integers outside 1..4096"));
        }
        if !(-2147483647..=2147483647).contains(&self.min_value) {
            return Err(super::invalid("min_value outside -2147483647..2147483647"));
        }
        if !(-2147483647..=2147483647).contains(&self.max_value) {
            return Err(super::invalid("max_value outside -2147483647..2147483647"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "pseudo_random_integer_generator",
            self,
            data,
            max,
            |input, args| PseudoRandomIntegerGenerator.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("pseudo_random_integer_generator",4270,super::Bytes,super::Bytes).with_metadata(info!("generate","Apply Pseudo-Random Integer Generator to local input.",["生成"],"ABC","text")).variable_output().with_sample_args("{}")}
