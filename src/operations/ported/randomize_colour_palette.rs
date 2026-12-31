// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Randomize Colour Palette operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use image::{GenericImage, GenericImageView, Pixel, Rgba};
use md5::{Digest, Md5};

use super::{Failure, Param};

/// Randomize Colour Palette operation
struct RandomizeColourPalette;

impl RandomizeColourPalette {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let seed = args.first().and_then(|v| v.as_str()).unwrap_or("");

        if input.is_empty() {
            return Ok(input);
        }

        let format = image::guess_format(&input)
            .map_err(|e| Failure::InvalidInput(format!("Unsupported image format: {}", e)))?;

        let img = image::load_from_memory(&input)
            .map_err(|e| Failure::ProcessingError(format!("Failed to load image: {}", e)))?;

        let (width, height) = img.dimensions();
        let mut result_img = img.clone();

        // CyberChef logic:
        // rgbString = this.bitmap.data.slice(idx, idx + 3).join(".");
        // rgbHash = runHash("md5", Utils.strToArrayBuffer(seed + rgbString));
        // rgbHex = rgbHash.substr(0, 6) + "ff";
        // parsedImage.setPixelColor(parseInt(rgbHex, 16), x, y);

        for y in 0..height {
            for x in 0..width {
                let pixel = img.get_pixel(x, y);
                let rgba = pixel.to_rgba();
                let rgb_string = format!("{}.{}.{}", rgba[0], rgba[1], rgba[2]);

                let mut hasher = Md5::new();
                hasher.update(seed.as_bytes());
                hasher.update(rgb_string.as_bytes());
                let hash = hasher.finalize();

                // Take first 3 bytes from hash for RGB
                let new_r = hash[0];
                let new_g = hash[1];
                let new_b = hash[2];

                result_img.put_pixel(x, y, Rgba([new_r, new_g, new_b, rgba[3]]));
            }
        }

        let mut output = Vec::new();
        let mut cursor = Cursor::new(&mut output);

        result_img
            .write_to(&mut cursor, format)
            .map_err(|e| Failure::ProcessingError(format!("Failed to write image: {}", e)))?;

        Ok(output)
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    seed: String,
}
impl Default for Params {
    fn default() -> Self {
        Self { seed: "".into() }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply(
            "randomize_colour_palette",
            self,
            data,
            max,
            |input, args| RandomizeColourPalette.transform(input, args),
        )
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("randomize_colour_palette",3520,super::Bytes,super::Bytes).with_metadata(info!("image","Randomizes each colour in an image's colour palette. This can often reveal text or symbols that were previously a very similar colour to their surroundings, a technique sometimes used in Steganography.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
