// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Extract LSB operation.
 * -----------------------------------------------------------------------------
 */

use image::GenericImageView;

use super::{Failure, Param};

/// Extract LSB operation
struct ExtractLSB;

impl ExtractLSB {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let bit = args.get(5).and_then(|v| v.as_usize()).unwrap_or(0);
        if bit > 7 {
            return Err(Failure::InvalidArgument {
                name: "Bit".to_string(),
                reason: "Must be between 0 and 7".to_string(),
            });
        }

        let pixel_order = args.get(4).and_then(|v| v.as_str()).unwrap_or("Row");

        let mut colours = Vec::new();
        for i in 0..4 {
            if let Some(c) = args.get(i).and_then(|v| v.as_str()) {
                match c {
                    "R" => colours.push(0),
                    "G" => colours.push(1),
                    "B" => colours.push(2),
                    "A" => colours.push(3),
                    _ => {}
                }
            }
        }

        let img = image::load_from_memory(&input)
            .map_err(|e| Failure::ProcessingError(format!("Failed to load image: {}", e)))?;

        let (width, height) = img.dimensions();
        let rgba = img.to_rgba8();

        let mut bits = Vec::new();

        if pixel_order == "Row" {
            for pixel in rgba.pixels() {
                for &colour in &colours {
                    bits.push((pixel[colour] >> bit) & 1);
                }
            }
        } else {
            for x in 0..width {
                for y in 0..height {
                    let pixel = rgba.get_pixel(x, y);
                    for &colour in &colours {
                        bits.push((pixel[colour] >> bit) & 1);
                    }
                }
            }
        }

        let mut output = Vec::with_capacity(bits.len().div_ceil(8));
        for chunk in bits.chunks(8) {
            let mut byte = 0u8;
            for (i, &b) in chunk.iter().enumerate() {
                if b == 1 {
                    byte |= 1 << (chunk.len() - 1 - i);
                }
            }
            output.push(byte);
        }

        Ok(output)
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ColourPattern1Choice {
    #[serde(rename = "R")]
    V0,
    #[serde(rename = "G")]
    V1,
    #[serde(rename = "B")]
    V2,
    #[serde(rename = "A")]
    V3,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ColourPattern2Choice {
    #[serde(rename = "")]
    V0,
    #[serde(rename = "R")]
    V1,
    #[serde(rename = "G")]
    V2,
    #[serde(rename = "B")]
    V3,
    #[serde(rename = "A")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ColourPattern3Choice {
    #[serde(rename = "")]
    V0,
    #[serde(rename = "R")]
    V1,
    #[serde(rename = "G")]
    V2,
    #[serde(rename = "B")]
    V3,
    #[serde(rename = "A")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ColourPattern4Choice {
    #[serde(rename = "")]
    V0,
    #[serde(rename = "R")]
    V1,
    #[serde(rename = "G")]
    V2,
    #[serde(rename = "B")]
    V3,
    #[serde(rename = "A")]
    V4,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum PixelOrderChoice {
    #[serde(rename = "Row")]
    V0,
    #[serde(rename = "Column")]
    V1,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    colour_pattern_1: ColourPattern1Choice,
    colour_pattern_2: ColourPattern2Choice,
    colour_pattern_3: ColourPattern3Choice,
    colour_pattern_4: ColourPattern4Choice,
    pixel_order: PixelOrderChoice,
    #[schemars(range(min = 0, max = 7))]
    bit: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            colour_pattern_1: ColourPattern1Choice::V0,
            colour_pattern_2: ColourPattern2Choice::V0,
            colour_pattern_3: ColourPattern3Choice::V0,
            colour_pattern_4: ColourPattern4Choice::V0,
            pixel_order: PixelOrderChoice::V0,
            bit: 0,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(0..=7).contains(&self.bit) {
            return Err(super::invalid("bit outside 0..7"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("extract_lsb", self, data, max, |input, args| {
            ExtractLSB.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("extract_lsb",3740,super::Bytes,super::Bytes).with_metadata(info!("extract","Extracts the Least Significant Bit data from each pixel in an image. This is a common way to hide data in Steganography.",["提取"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
