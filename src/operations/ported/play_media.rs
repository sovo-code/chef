// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Play Media operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Play Media operation
struct PlayMedia;

impl PlayMedia {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(Vec::new());
        }

        let input_format = args.first().and_then(|v| v.as_str()).unwrap_or("Raw");

        let data = match input_format {
            "Hex" => {
                let s = String::from_utf8_lossy(&input).replace(|c: char| c.is_whitespace(), "");
                hex::decode(s).map_err(|e| Failure::InvalidInput(format!("Invalid hex: {}", e)))?
            }
            "Base64" => {
                let s = String::from_utf8_lossy(&input).replace(|c: char| c.is_whitespace(), "");
                data_encoding::BASE64
                    .decode(s.as_bytes())
                    .map_err(|e| Failure::InvalidInput(format!("Invalid base64: {}", e)))?
            }
            "Raw" => input,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Input format".to_string(),
                    reason: "Unknown format".to_string(),
                });
            }
        };

        // Validate if it is audio or video
        // Common magic bytes:
        // MP4: [4..8] == "ftyp"
        // FLV: [0..3] == "FLV\x01"
        // WAV: [0..4] == "RIFF", [8..12] == "WAVE"
        // MP3: [0..3] == "ID3" or [0..2] == [0xFF, 0xFB]
        // OGG: [0..4] == "OggS"
        // WEBM/MKV: [0..4] == [0x1A, 0x45, 0xDF, 0xA3]

        let is_media = (data.len() > 8 && &data[4..8] == b"ftyp") || // MP4
            (data.len() > 4 && &data[0..4] == b"FLV\x01") || // FLV
            (data.len() > 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE") || // WAV
            (data.len() > 3 && &data[0..3] == b"ID3") || // MP3 with ID3
            (data.len() > 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0) || // MP3 raw
            (data.len() > 4 && &data[0..4] == b"OggS") || // OGG
            (data.len() > 4 && data[0..4] == [0x1A, 0x45, 0xDF, 0xA3]); // WebM/MKV

        if !is_media {
            return Err(Failure::InvalidInput(
                "Invalid or unrecognised file type".to_string(),
            ));
        }

        Ok(data)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum InputFormatChoice {
    #[serde(rename = "Raw")]
    V0,
    #[serde(rename = "Hex")]
    V1,
    #[serde(rename = "Base64")]
    V2,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    input_format: InputFormatChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            input_format: InputFormatChoice::V0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("play_media", self, data, max, |input, args| {
            PlayMedia.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("play_media",4820,super::Bytes,super::Bytes).with_metadata(info!("format","Validate media headers and return media bytes without playback.",["互操作"],"4f67675300","hex"))}
