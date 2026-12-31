// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Disassemble ARM operation.
 * -----------------------------------------------------------------------------
 */

use capstone::prelude::*;

use super::{Failure, Param};

struct DisassembleArm;

impl DisassembleArm {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.len() > 524288 {
            return Err(Failure::InvalidInput("Hex input exceeds 512 KiB".into()));
        }
        {
            let input_str = String::from_utf8_lossy(&input);
            let hex_input: String = input_str.chars().filter(|c| !c.is_whitespace()).collect();

            if hex_input.is_empty() {
                return Ok(Vec::new());
            }

            if hex_input.len() % 2 != 0 {
                return Err(Failure::InvalidInput(
                    "Invalid hexadecimal input. Length must be even.".to_string(),
                ));
            }

            // Slice the bytes, not the `&str`. Non-ASCII input becomes U+FFFD
            // replacement characters, which are three bytes each: the length
            // stays even while `hex_input[i..i + 2]` lands inside a character
            // and panics. Eight 0xFF bytes were enough to reach it.
            let hex_bytes = hex_input.as_bytes();
            let invalid_hex = || {
                Failure::InvalidInput(
                    "Invalid hexadecimal input. Please provide valid hex characters only."
                        .to_string(),
                )
            };
            let bytes = (0..hex_bytes.len())
                .step_by(2)
                .map(|i| {
                    let pair =
                        std::str::from_utf8(&hex_bytes[i..i + 2]).map_err(|_| invalid_hex())?;
                    u8::from_str_radix(pair, 16).map_err(|_| invalid_hex())
                })
                .collect::<Result<Vec<u8>, Failure>>()?;

            let architecture = args
                .first()
                .and_then(|a| a.as_str())
                .unwrap_or("ARM (32-bit)");
            let mode_arg = args.get(1).and_then(|a| a.as_str()).unwrap_or("ARM");
            let endianness = args
                .get(2)
                .and_then(|a| a.as_str())
                .unwrap_or("Little Endian");
            let start_address = args.get(3).and_then(|a| a.as_usize()).unwrap_or(0) as u64;
            let show_hex = args.get(4).and_then(|a| a.as_bool()).unwrap_or(true);
            let show_position = args.get(5).and_then(|a| a.as_bool()).unwrap_or(true);

            let endian = if endianness == "Big Endian" {
                capstone::Endian::Big
            } else {
                capstone::Endian::Little
            };

            let cs = if architecture == "ARM64 (AArch64)" {
                Capstone::new()
                    .arm64()
                    .mode(capstone::arch::arm64::ArchMode::Arm)
                    .endian(endian)
                    .build()
                    .map_err(|e| {
                        Failure::ProcessingError(format!(
                            "Failed to initialise Capstone disassembler: {}",
                            e
                        ))
                    })?
            } else {
                let builder = Capstone::new().arm().endian(endian);
                let arm_mode;
                let mut extra_modes = Vec::new();

                match mode_arg {
                    "ARM" => arm_mode = capstone::arch::arm::ArchMode::Arm,
                    "Thumb" => arm_mode = capstone::arch::arm::ArchMode::Thumb,
                    "Thumb + Cortex-M" => {
                        arm_mode = capstone::arch::arm::ArchMode::Thumb;
                        extra_modes.push(capstone::arch::arm::ArchExtraMode::MClass);
                    }
                    "ARMv8" => {
                        arm_mode = capstone::arch::arm::ArchMode::Arm;
                        extra_modes.push(capstone::arch::arm::ArchExtraMode::V8);
                    }
                    _ => arm_mode = capstone::arch::arm::ArchMode::Arm,
                }

                builder
                    .mode(arm_mode)
                    .extra_mode(extra_modes.into_iter())
                    .build()
                    .map_err(|e| {
                        Failure::ProcessingError(format!(
                            "Failed to initialise Capstone disassembler: {}",
                            e
                        ))
                    })?
            };

            let instructions = cs
                .disasm_all(&bytes, start_address)
                .map_err(|e| Failure::ProcessingError(format!("Disassembly failed: {}", e)))?;

            if instructions.is_empty() {
                return Err(Failure::ProcessingError(format!(
                    "No valid {} instructions found in input. The bytes may be for a different architecture or mode.",
                    architecture
                )));
            }

            let mut output = String::new();
            for insn in instructions.as_ref() {
                if show_position {
                    output.push_str(&format!("0x{:08x}  ", insn.address()));
                }
                if show_hex {
                    let bytes_hex = insn
                        .bytes()
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<String>();
                    output.push_str(&format!("{:16}  ", bytes_hex));
                }

                if let Some(mnemonic) = insn.mnemonic() {
                    output.push_str(mnemonic);
                }

                if let Some(op_str) = insn.op_str()
                    && !op_str.is_empty()
                {
                    output.push(' ');
                    output.push_str(op_str);
                }
                output.push('\n');
            }

            if output.ends_with('\n') {
                output.pop();
            }

            Ok(output.into_bytes())
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ArchitectureChoice {
    #[serde(rename = "ARM (32-bit)")]
    V0,
    #[serde(rename = "ARM64 (AArch64)")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ModeChoice {
    #[serde(rename = "ARM")]
    V0,
    #[serde(rename = "Thumb")]
    V1,
    #[serde(rename = "Thumb + Cortex-M")]
    V2,
    #[serde(rename = "ARMv8")]
    V3,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum EndiannessChoice {
    #[serde(rename = "Little Endian")]
    V0,
    #[serde(rename = "Big Endian")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    architecture: ArchitectureChoice,
    mode: ModeChoice,
    endianness: EndiannessChoice,
    #[schemars(range(min = 0, max = 4294967295i64))]
    starting_address_hex: i64,
    show_instruction_hex: bool,
    show_instruction_position: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            architecture: ArchitectureChoice::V0,
            mode: ModeChoice::V0,
            endianness: EndiannessChoice::V0,
            starting_address_hex: 0,
            show_instruction_hex: true,
            show_instruction_position: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=4294967295).contains(&self.starting_address_hex) {
            return Err(super::invalid("starting_address_hex outside 0..4294967295"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("disassemble_arm", self, data, max, |input, args| {
            DisassembleArm.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("disassemble_arm",4670,super::Bytes,super::Text).with_metadata(info!("code","Disassemble ARM, Thumb or AArch64 hex instructions.",["互操作"],"1eff2fe1","text"))}
