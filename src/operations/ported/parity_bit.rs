// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parity Bit operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Parity Bit operation
///
/// A parity bit, or check bit, is the simplest form of error detection.
struct ParityBit;

impl ParityBit {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(input);
        }

        let mode = args
            .first()
            .and_then(|a| a.as_str())
            .unwrap_or("Even Parity");
        let position = args.get(1).and_then(|a| a.as_str()).unwrap_or("Start");
        let operation = args.get(2).and_then(|a| a.as_str()).unwrap_or("Encode");
        let delimiter = args.get(3).and_then(|a| a.as_str()).unwrap_or("");

        if !delimiter.is_empty() {
            let blocks: Vec<&[u8]> = input.split(|&b| b == delimiter.as_bytes()[0]).collect();
            let mut results = Vec::new();

            for block in &blocks {
                let result = self.process_block(block, mode, position, operation)?;
                results.extend_from_slice(&result);
                if !delimiter.is_empty() {
                    results.push(delimiter.as_bytes()[0]);
                }
            }

            // Remove trailing delimiter
            if !results.is_empty() && results[results.len() - 1] == delimiter.as_bytes()[0] {
                results.pop();
            }

            return Ok(results);
        }

        self.process_block(&input, mode, position, operation)
    }
}

impl ParityBit {
    fn process_block(
        &self,
        input: &[u8],
        mode: &str,
        position: &str,
        operation: &str,
    ) -> Result<Vec<u8>, Failure> {
        if operation == "Encode" {
            self.encode_parity(input, mode, position)
        } else {
            self.decode_parity(input, mode, position)
        }
    }

    fn encode_parity(&self, input: &[u8], mode: &str, position: &str) -> Result<Vec<u8>, Failure> {
        let odd_parity = mode == "Odd Parity";
        let mut output = Vec::new();

        for &byte in input {
            let ones = byte.count_ones();
            let parity = (ones % 2) == 1;

            let parity_bit = if odd_parity { !parity } else { parity } as u8;

            if position == "Start" {
                output.push(parity_bit);
            }
            output.push(byte);
            if position == "End" {
                output.push(parity_bit);
            }
        }

        Ok(output)
    }

    fn decode_parity(&self, input: &[u8], mode: &str, position: &str) -> Result<Vec<u8>, Failure> {
        let odd_parity = mode == "Odd Parity";
        let mut output = Vec::new();
        let mut i = 0;

        while i < input.len() {
            let parity_bit = if position == "Start" && i < input.len() {
                input[i]
            } else {
                0
            };

            i += 1;

            if i >= input.len() {
                break;
            }

            let byte = input[i];
            i += 1;

            let ones = byte.count_ones();
            let actual_parity = (ones % 2) == 1;

            let expected_parity = if odd_parity {
                !actual_parity
            } else {
                actual_parity
            };

            if parity_bit as u32 == expected_parity as u32 {
                output.push(byte);
            }
            // Skip byte if parity doesn't match
        }

        Ok(output)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "Even Parity")]
    V0,
    #[serde(rename = "Odd Parity")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum PositionChoice {
    #[serde(rename = "Start")]
    V0,
    #[serde(rename = "End")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EncodeOrDecodeChoice {
    #[serde(rename = "Encode")]
    V0,
    #[serde(rename = "Decode")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    mode: ModeChoice,
    position: PositionChoice,
    encode_or_decode: EncodeOrDecodeChoice,
    delimiter: String,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            mode: ModeChoice::V0,
            position: PositionChoice::V0,
            encode_or_decode: EncodeOrDecodeChoice::V0,
            delimiter: "".into(),
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("parity_bit", self, data, max, |input, args| {
            ParityBit.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parity_bit",3210,super::Bytes,super::Bytes).with_metadata(info!("analysis","A parity bit, or check bit, is the simplest form of error detection. It is a bit which is added to a string of bits and represents if the number of 1's in the binary string is an even number or odd number.",["分析"],"01","hex"))}
