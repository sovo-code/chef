// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the LZNT1 Decompress operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// LZNT1 Decompress operation
struct LZNT1Decompress;

impl LZNT1Decompress {
    fn decompress(compressed: &[u8]) -> Result<Vec<u8>, Failure> {
        let mut decompressed = Vec::new();
        let mut coffset = 0;

        while coffset + 2 <= compressed.len() {
            let header = u16::from_le_bytes([compressed[coffset], compressed[coffset + 1]]);
            coffset += 2;

            // Bits 0-11: Size - 3
            // Bits 12-14: Signature (3)
            // Bit 15: Compressed flag
            let size = (header & 0x0FFF) as usize + 1;
            let compressed_block = (header & 0x8000) != 0;
            if coffset + size > compressed.len() {
                return Err(Failure::InvalidInput("Truncated LZNT1 block".into()));
            }
            let block_end = coffset + size;

            if !compressed_block {
                let to_copy = (block_end - coffset).min(size);
                decompressed.extend_from_slice(&compressed[coffset..coffset + to_copy]);
                coffset += to_copy;
            } else {
                let block_start_offset = decompressed.len();
                while coffset < block_end {
                    let flags = compressed[coffset];
                    coffset += 1;

                    for i in 0..8 {
                        if coffset >= block_end {
                            break;
                        }

                        if (flags >> i) & 1 == 0 {
                            decompressed.push(compressed[coffset]);
                            coffset += 1;
                        } else {
                            if coffset + 2 > block_end {
                                return Err(Failure::InvalidInput("Truncated LZNT1 token".into()));
                            }
                            let meta =
                                u16::from_le_bytes([compressed[coffset], compressed[coffset + 1]]);
                            coffset += 2;

                            let current_offset_in_block = decompressed.len() - block_start_offset;
                            if current_offset_in_block == 0 {
                                return Err(Failure::ProcessingError(
                                    "Invalid LZNT1 stream: compression token at start of block"
                                        .to_string(),
                                ));
                            }

                            let mut len_bits = 12;
                            let mut temp = current_offset_in_block - 1;
                            while temp >= 0x10 {
                                temp >>= 1;
                                len_bits -= 1;
                            }
                            len_bits = std::cmp::max(len_bits, 4);

                            let len = (meta & ((1 << len_bits) - 1)) as usize + 3;
                            let disp = (meta >> len_bits) as usize + 1;

                            if current_offset_in_block < disp
                                || current_offset_in_block + len > 4096
                            {
                                return Err(Failure::ProcessingError(
                                    "Invalid displacement".to_string(),
                                ));
                            }

                            for source_offset in (decompressed.len() - disp..).take(len) {
                                let val = decompressed[source_offset];
                                decompressed.push(val);
                            }
                        }
                    }
                }
            }
        }
        if coffset != compressed.len() {
            return Err(Failure::InvalidInput("Trailing LZNT1 byte".into()));
        }
        Ok(decompressed)
    }
}

impl LZNT1Decompress {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        Self::decompress(&input)
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("lznt1_decompress", self, data, max, |input, args| {
            LZNT1Decompress.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("lznt1_decompress",3180,super::Bytes,super::Bytes).with_metadata(info!("compression","Decompresses data using the LZNT1 algorithm. Similar to the Windows API RtlDecompressBuffer .",["压缩"],"0230414243","hex"))}
