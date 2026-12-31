// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Add Text To Image operation.
 * -----------------------------------------------------------------------------
 */

use std::io::Cursor;

use font8x8::UnicodeFonts;
use image::{DynamicImage, ImageFormat, Rgba};

use super::{Failure, Param};

/// Add Text To Image operation
struct AddTextToImage;

impl AddTextToImage {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let text = args.first().and_then(|v| v.as_str()).unwrap_or("");
        let h_align = args.get(1).and_then(|v| v.as_str()).unwrap_or("None");
        let v_align = args.get(2).and_then(|v| v.as_str()).unwrap_or("None");
        let mut x_pos = args.get(3).and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let mut y_pos = args.get(4).and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let size = args.get(5).and_then(|v| v.as_f64()).unwrap_or(32.0) as f32;
        if size <= 0.0 {
            return Err(Failure::InvalidArgument {
                name: "Size".into(),
                reason: "Font size must be positive".into(),
            });
        }
        let channel = |index| {
            args.get(index)
                .and_then(Param::as_i64)
                .unwrap_or(255)
                .clamp(0, 255) as u8
        };
        let colour = Rgba([channel(6), channel(7), channel(8), channel(9)]);

        if input.is_empty() {
            return Ok(input);
        }

        let format = image::guess_format(&input)
            .map_err(|e| Failure::InvalidInput(format!("Unsupported image format: {}", e)))?;

        let mut img = image::load_from_memory(&input)
            .map_err(|e| Failure::ProcessingError(format!("Failed to load image: {}", e)))?;

        let scale = (size / 8.0).round().max(1.0) as i32;
        let lines: Vec<_> = text.lines().collect();
        let text_width = lines
            .iter()
            .map(|line| line.chars().count() as i32 * 9 * scale)
            .max()
            .unwrap_or(0);
        let text_height = lines.len() as i32 * 9 * scale;
        let mut rgba_img = img.to_rgba8();
        let (width, height) = rgba_img.dimensions();
        match h_align {
            "Left" => x_pos = 0,
            "Center" => x_pos = (width as i32 - text_width) / 2,
            "Right" => x_pos = width as i32 - text_width,
            _ => {}
        }
        match v_align {
            "Top" => y_pos = 0,
            "Middle" => y_pos = (height as i32 - text_height) / 2,
            "Bottom" => y_pos = height as i32 - text_height,
            _ => {}
        }
        for (line_index, line) in lines.iter().enumerate() {
            for (column, character) in line.chars().enumerate() {
                let glyph = font8x8::BASIC_FONTS
                    .get(character)
                    .or_else(|| font8x8::BASIC_FONTS.get('?'))
                    .unwrap();
                draw_bitmap_glyph(
                    &mut rgba_img,
                    &glyph,
                    x_pos + column as i32 * 9 * scale,
                    y_pos + line_index as i32 * 9 * scale,
                    scale,
                    colour,
                );
            }
        }
        img = DynamicImage::ImageRgba8(rgba_img);

        let mut output = Vec::new();
        let mut cursor = Cursor::new(&mut output);

        let write_format = if format == ImageFormat::Gif {
            ImageFormat::Png
        } else {
            format
        };

        img.write_to(&mut cursor, write_format)
            .map_err(|e| Failure::ProcessingError(format!("Failed to write image: {}", e)))?;

        Ok(output)
    }
}

fn draw_bitmap_glyph(
    image: &mut image::RgbaImage,
    glyph: &[u8; 8],
    x: i32,
    y: i32,
    scale: i32,
    colour: Rgba<u8>,
) {
    for (row, bits) in glyph.iter().enumerate() {
        for column in 0..8 {
            if bits & (1 << column) == 0 {
                continue;
            }
            for dy in 0..scale {
                for dx in 0..scale {
                    let px = x + column * scale + dx;
                    let py = y + row as i32 * scale + dy;
                    if px >= 0 && py >= 0 && px < image.width() as i32 && py < image.height() as i32
                    {
                        image.put_pixel(px as u32, py as u32, colour);
                    }
                }
            }
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum HorizontalAlignChoice {
    #[serde(rename = "None")]
    V0,
    #[serde(rename = "Left")]
    V1,
    #[serde(rename = "Center")]
    V2,
    #[serde(rename = "Right")]
    V3,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum VerticalAlignChoice {
    #[serde(rename = "None")]
    V0,
    #[serde(rename = "Top")]
    V1,
    #[serde(rename = "Middle")]
    V2,
    #[serde(rename = "Bottom")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    text: String,
    horizontal_align: HorizontalAlignChoice,
    vertical_align: VerticalAlignChoice,
    #[schemars(range(min=-4096,max=4096))]
    x_position: i64,
    #[schemars(range(min=-4096,max=4096))]
    y_position: i64,
    #[schemars(range(min = 1, max = 256))]
    size: i64,
    #[schemars(range(min = 0, max = 255))]
    red: i64,
    #[schemars(range(min = 0, max = 255))]
    green: i64,
    #[schemars(range(min = 0, max = 255))]
    blue: i64,
    #[schemars(range(min = 0, max = 255))]
    alpha: i64,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            text: "".into(),
            horizontal_align: HorizontalAlignChoice::V0,
            vertical_align: VerticalAlignChoice::V0,
            x_position: 0,
            y_position: 0,
            size: 32,
            red: 255,
            green: 255,
            blue: 255,
            alpha: 255,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(-4096..=4096).contains(&self.x_position) {
            return Err(super::invalid("x_position outside -4096..4096"));
        }
        if !(-4096..=4096).contains(&self.y_position) {
            return Err(super::invalid("y_position outside -4096..4096"));
        }
        if !(1..=256).contains(&self.size) {
            return Err(super::invalid("size outside 1..256"));
        }
        if !(0..=255).contains(&self.red) {
            return Err(super::invalid("red outside 0..255"));
        }
        if !(0..=255).contains(&self.green) {
            return Err(super::invalid("green outside 0..255"));
        }
        if !(0..=255).contains(&self.blue) {
            return Err(super::invalid("blue outside 0..255"));
        }
        if !(0..=255).contains(&self.alpha) {
            return Err(super::invalid("alpha outside 0..255"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("add_text_to_image", self, data, max, |input, args| {
            AddTextToImage.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("add_text_to_image",3510,super::Bytes,super::Bytes).with_metadata(info!("image","Adds text onto an image. Text can be horizontally or vertically aligned, or the position can be manually specified.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
