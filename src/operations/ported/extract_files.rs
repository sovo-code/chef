// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Extract Files operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Extract Files operation
struct ExtractFiles;

#[allow(dead_code)]
struct FileSignature {
    name: &'static str,
    extension: &'static str,
    mime: &'static str,
    sig: &'static [u8],
    end_sig: Option<&'static [u8]>,
}

impl ExtractFiles {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let min_size = args.get(4).and_then(|v| v.as_usize()).unwrap_or(100);

        let mut signatures = Vec::new();
        if args.first().and_then(|v| v.as_bool()).unwrap_or(true) {
            signatures.push(FileSignature {
                name: "PNG",
                extension: "png",
                mime: "image/png",
                sig: &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
                end_sig: Some(&[0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82]),
            });
            signatures.push(FileSignature {
                name: "JPG",
                extension: "jpg",
                mime: "image/jpeg",
                sig: &[0xFF, 0xD8, 0xFF],
                end_sig: Some(&[0xFF, 0xD9]),
            });
            signatures.push(FileSignature {
                name: "GIF",
                extension: "gif",
                mime: "image/gif",
                sig: &[0x47, 0x49, 0x46, 0x38],
                end_sig: Some(&[0x00, 0x3B]),
            });
        }
        if args.get(1).and_then(|v| v.as_bool()).unwrap_or(true) {
            signatures.push(FileSignature {
                name: "PDF",
                extension: "pdf",
                mime: "application/pdf",
                sig: b"%PDF-",
                end_sig: Some(b"%%EOF"),
            });
        }
        if args.get(2).and_then(|v| v.as_bool()).unwrap_or(true) {
            signatures.push(FileSignature {
                name: "ZIP",
                extension: "zip",
                mime: "application/zip",
                sig: &[0x50, 0x4B, 0x03, 0x04],
                end_sig: None,
            });
        }

        let mut output = Vec::new();
        let mut i = 0;
        while i < input.len() {
            for signature in &signatures {
                if i + signature.sig.len() <= input.len()
                    && &input[i..i + signature.sig.len()] == signature.sig
                {
                    let mut end = input.len();
                    if let Some(end_sig) = signature.end_sig {
                        if let Some(pos) = input[i + signature.sig.len()..]
                            .windows(end_sig.len())
                            .position(|w| w == end_sig)
                        {
                            end = i + signature.sig.len() + pos + end_sig.len();
                        }
                    } else if signature.name == "ZIP" {
                        // Cap an archive without a cheaply discoverable terminator at 1 MiB.
                        end = std::cmp::min(i + 1024 * 1024, input.len());
                    }

                    let file_data = &input[i..end];
                    if file_data.len() >= min_size {
                        output.extend_from_slice(
                            format!("--- Extracted {} ---\n", signature.name).as_bytes(),
                        );
                        output.extend_from_slice(file_data);
                        output.extend_from_slice(b"\n");
                        i = end;
                        break;
                    }
                }
            }
            i += 1;
        }

        if output.is_empty() {
            Ok("No files found.".to_string().into_bytes())
        } else {
            Ok(output)
        }
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    images: bool,
    documents: bool,
    archives: bool,
    ignore_failed_extractions: bool,
    #[schemars(range(min = 0, max = 16777216))]
    minimum_file_size: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            images: true,
            documents: true,
            archives: true,
            ignore_failed_extractions: true,
            minimum_file_size: 100,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=16777216).contains(&self.minimum_file_size) {
            return Err(super::invalid("minimum_file_size outside 0..16777216"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("extract_files", self, data, max, |input, args| {
            ExtractFiles.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("extract_files",3070,super::Bytes,super::Bytes).with_metadata(info!("extract","Carves PNG, JPEG, GIF, PDF, and ZIP signatures from binary input. Matching payloads are returned in a deterministic binary envelope with an ASCII file-type header before each payload.",["提取"],"ABC","text"))}
