// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Disassemble x86 operation.
 * -----------------------------------------------------------------------------
 */

use capstone::prelude::*;

use super::{Failure, Param};

/// Disassemble x86 operation
struct DisassembleX86;

impl DisassembleX86 {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.len() > 524288 {
            return Err(Failure::InvalidInput("Hex input exceeds 512 KiB".into()));
        }
        {
            let bit_mode = args.first().and_then(|v| v.as_str()).unwrap_or("64");
            let offset = args[2].as_usize().unwrap_or(0) * 16
                + args.get(3).and_then(|v| v.as_usize()).unwrap_or(0);
            let show_hex = args.get(4).and_then(|v| v.as_bool()).unwrap_or(true);
            let show_pos = args.get(5).and_then(|v| v.as_bool()).unwrap_or(true);

            let input_str = String::from_utf8(input)
                .map_err(|_| Failure::InvalidInput("Invalid UTF-8 input".to_string()))?;
            let clean_input = input_str.replace(|c: char| c.is_whitespace(), "");
            let code = hex::decode(clean_input)
                .map_err(|e| Failure::InvalidInput(format!("Invalid hex input: {}", e)))?;

            let mode = match bit_mode {
                "64" => arch::x86::ArchMode::Mode64,
                "32" => arch::x86::ArchMode::Mode32,
                "16" => arch::x86::ArchMode::Mode16,
                _ => {
                    return Err(Failure::InvalidArgument {
                        name: "Bit mode".to_string(),
                        reason: format!("Unsupported bit mode: {}", bit_mode),
                    });
                }
            };

            let cs = Capstone::new()
                .x86()
                .mode(mode)
                .syntax(arch::x86::ArchSyntax::Intel)
                .build()
                .map_err(|e| {
                    Failure::ProcessingError(format!("Failed to initialize Capstone: {}", e))
                })?;

            let insns = cs
                .disasm_all(&code, offset as u64)
                .map_err(|e| Failure::ProcessingError(format!("Disassembly failed: {}", e)))?;

            if insns.is_empty() {
                return Err(Failure::InvalidInput("No valid instructions".into()));
            }
            let mut output = String::new();
            for i in insns.as_ref() {
                if show_pos {
                    output.push_str(&format!("{:08x}  ", i.address()));
                }
                if show_hex {
                    let bytes = i.bytes();
                    let hex_bytes = hex::encode(bytes);
                    output.push_str(&format!("{:<20} ", hex_bytes));
                }
                output.push_str(&format!(
                    "{} {}\n",
                    i.mnemonic().unwrap_or(""),
                    i.op_str().unwrap_or("")
                ));
            }

            Ok(output.into_bytes())
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum BitModeChoice {
    #[serde(rename = "64")]
    V0,
    #[serde(rename = "32")]
    V1,
    #[serde(rename = "16")]
    V2,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum CompatibilityChoice {
    #[serde(rename = "Full x86 architecture")]
    V0,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    bit_mode: BitModeChoice,
    compatibility: CompatibilityChoice,
    #[schemars(range(min = 0, max = 65535))]
    code_segment_cs: i64,
    #[schemars(range(min = 0, max = 4294967295i64))]
    offset_ip: i64,
    show_instruction_hex: bool,
    show_instruction_position: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            bit_mode: BitModeChoice::V0,
            compatibility: CompatibilityChoice::V0,
            code_segment_cs: 0,
            offset_ip: 0,
            show_instruction_hex: true,
            show_instruction_position: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=65535).contains(&self.code_segment_cs) {
            return Err(super::invalid("code_segment_cs outside 0..65535"));
        }
        if !(0..=4294967295).contains(&self.offset_ip) {
            return Err(super::invalid("offset_ip outside 0..4294967295"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("disassemble_x86", self, data, max, |input, args| {
            DisassembleX86.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("disassemble_x86",4660,super::Bytes,super::Text).with_metadata(info!("code","Disassemble hexadecimal x86 instructions using Capstone.",["互操作"],"90 c3","text"))}
