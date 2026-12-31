// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Split Colour Channels operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use image::{GenericImageView, ImageBuffer, Rgba};
use zip::{ZipWriter, write::SimpleFileOptions};

use super::{Failure, Param};

/// Split Colour Channels operation
struct SplitColourChannels;

impl SplitColourChannels {
    fn transform(&self, input: Vec<u8>, _args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Ok(input);
        }

        let img = image::load_from_memory(&input)
            .map_err(|e| Failure::ProcessingError(format!("Failed to load image: {}", e)))?;

        let (width, height) = img.dimensions();

        let mut red_img = ImageBuffer::new(width, height);
        let mut green_img = ImageBuffer::new(width, height);
        let mut blue_img = ImageBuffer::new(width, height);

        for (x, y, pixel) in img.pixels() {
            let Rgba([r, g, b, a]) = pixel;
            red_img.put_pixel(x, y, Rgba([r, 0, 0, a]));
            green_img.put_pixel(x, y, Rgba([0, g, 0, a]));
            blue_img.put_pixel(x, y, Rgba([0, 0, b, a]));
        }

        let mut zip_buf = Vec::new();
        {
            let mut zip = ZipWriter::new(Cursor::new(&mut zip_buf));
            let options =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);

            // Red channel
            zip.start_file("red.png", options)
                .map_err(|e| Failure::ProcessingError(format!("Zip error: {}", e)))?;
            let mut red_buf = Vec::new();
            image::DynamicImage::ImageRgba8(red_img)
                .write_to(&mut Cursor::new(&mut red_buf), image::ImageFormat::Png)
                .map_err(|e| Failure::ProcessingError(format!("Failed to write red PNG: {}", e)))?;
            std::io::Write::write_all(&mut zip, &red_buf)
                .map_err(|e| Failure::ProcessingError(format!("Zip write error: {}", e)))?;

            // Green channel
            zip.start_file("green.png", options)
                .map_err(|e| Failure::ProcessingError(format!("Zip error: {}", e)))?;
            let mut green_buf = Vec::new();
            image::DynamicImage::ImageRgba8(green_img)
                .write_to(&mut Cursor::new(&mut green_buf), image::ImageFormat::Png)
                .map_err(|e| {
                    Failure::ProcessingError(format!("Failed to write green PNG: {}", e))
                })?;
            std::io::Write::write_all(&mut zip, &green_buf)
                .map_err(|e| Failure::ProcessingError(format!("Zip write error: {}", e)))?;

            // Blue channel
            zip.start_file("blue.png", options)
                .map_err(|e| Failure::ProcessingError(format!("Zip error: {}", e)))?;
            let mut blue_buf = Vec::new();
            image::DynamicImage::ImageRgba8(blue_img)
                .write_to(&mut Cursor::new(&mut blue_buf), image::ImageFormat::Png)
                .map_err(|e| {
                    Failure::ProcessingError(format!("Failed to write blue PNG: {}", e))
                })?;
            std::io::Write::write_all(&mut zip, &blue_buf)
                .map_err(|e| Failure::ProcessingError(format!("Zip write error: {}", e)))?;

            zip.finish()
                .map_err(|e| Failure::ProcessingError(format!("Zip finish error: {}", e)))?;
        }

        Ok(zip_buf)
    }
}
#[derive(Default, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("split_colour_channels", self, data, max, |input, args| {
            SplitColourChannels.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("split_colour_channels",3500,super::Bytes,super::Bytes).with_metadata(info!("image","Splits the given image into its red, green and blue colour channels.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
