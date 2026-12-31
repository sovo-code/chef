// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate QR Code operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Generate QR Code operation
struct GenerateQRCodeOp;

impl GenerateQRCodeOp {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let format = args.first().and_then(|a| a.as_str()).unwrap_or("PNG");
        let module_size = args.get(1).and_then(Param::as_usize).unwrap_or(5);
        let margin = args.get(2).and_then(Param::as_usize).unwrap_or(4);
        let correction = args.get(3).and_then(Param::as_str).unwrap_or("Medium");
        if input.is_empty() {
            return Err(Failure::InvalidInput("No input".to_string()));
        }
        if module_size == 0 || module_size > 256 {
            return Err(Failure::InvalidArgument {
                name: "Module size (px)".to_string(),
                reason: "must be between 1 and 256".to_string(),
            });
        }
        if margin > 256 {
            return Err(Failure::InvalidArgument {
                name: "Margin (num modules)".to_string(),
                reason: "must be between 0 and 256".to_string(),
            });
        }

        let level = match correction.to_ascii_lowercase().as_str() {
            "low" | "l" => qrcode::EcLevel::L,
            "medium" | "m" => qrcode::EcLevel::M,
            "quartile" | "q" => qrcode::EcLevel::Q,
            "high" | "h" => qrcode::EcLevel::H,
            _ => {
                return Err(Failure::InvalidArgument {
                    name: "Error correction".to_string(),
                    reason: "expected Low, Medium, Quartile, or High".to_string(),
                });
            }
        };
        let code = qrcode::QrCode::with_error_correction_level(&input, level)
            .map_err(|error| Failure::InvalidInput(error.to_string()))?;

        match format.to_ascii_uppercase().as_str() {
            "PNG" => render_png(&code, module_size, margin),
            "SVG" => Ok(render_svg(&code, module_size, margin).into_bytes()),
            _ => Err(Failure::InvalidArgument {
                name: "Image Format".to_string(),
                reason: "expected PNG or SVG".to_string(),
            }),
        }
    }
}

fn render_png(
    code: &qrcode::QrCode,
    module_size: usize,
    margin: usize,
) -> Result<Vec<u8>, Failure> {
    use image::{DynamicImage, GrayImage, ImageFormat, Luma};
    use std::io::Cursor;

    let qr_width = code.width();
    let image_width = (qr_width + margin * 2)
        .checked_mul(module_size)
        .and_then(|size| u32::try_from(size).ok())
        .ok_or_else(|| Failure::InvalidInput("QR image is too large".to_string()))?;
    let mut image = GrayImage::from_pixel(image_width, image_width, Luma([255]));
    for (index, color) in code.to_colors().iter().enumerate() {
        if *color != qrcode::Color::Dark {
            continue;
        }
        let module_x = index % qr_width + margin;
        let module_y = index / qr_width + margin;
        for y in 0..module_size {
            for x in 0..module_size {
                image.put_pixel(
                    ((module_x * module_size) + x) as u32,
                    ((module_y * module_size) + y) as u32,
                    Luma([0]),
                );
            }
        }
    }

    let mut output = Cursor::new(Vec::new());
    DynamicImage::ImageLuma8(image)
        .write_to(&mut output, ImageFormat::Png)
        .map_err(|error| Failure::ProcessingError(error.to_string()))?;
    Ok(output.into_inner())
}

fn render_svg(code: &qrcode::QrCode, module_size: usize, margin: usize) -> String {
    use std::fmt::Write;

    let qr_width = code.width();
    let image_width = (qr_width + margin * 2) * module_size;
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{image_width}" height="{image_width}" viewBox="0 0 {image_width} {image_width}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="white"/><path fill="black" d=""#
    );
    for (index, color) in code.to_colors().iter().enumerate() {
        if *color == qrcode::Color::Dark {
            let x = (index % qr_width + margin) * module_size;
            let y = (index / qr_width + margin) * module_size;
            let _ = write!(svg, "M{x} {y}h{module_size}v{module_size}h-{module_size}z");
        }
    }
    svg.push_str(r#""/></svg>"#);
    svg
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ImageFormatChoice {
    #[serde(rename = "PNG")]
    V0,
    #[serde(rename = "SVG")]
    V1,
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum ErrorCorrectionChoice {
    #[serde(rename = "Low")]
    V0,
    #[serde(rename = "Medium")]
    V1,
    #[serde(rename = "Quartile")]
    V2,
    #[serde(rename = "High")]
    V3,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    image_format: ImageFormatChoice,
    #[schemars(range(min = 1, max = 16))]
    module_size_px: i64,
    #[schemars(range(min = 0, max = 32))]
    margin_num_modules: i64,
    error_correction: ErrorCorrectionChoice,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            image_format: ImageFormatChoice::V0,
            module_size_px: 5,
            margin_num_modules: 4,
            error_correction: ErrorCorrectionChoice::V1,
        }
    }
}
impl crate::registry::Operation for Params {
    fn validate(&self) -> crate::engine::Result<()> {
        if !(1..=16).contains(&self.module_size_px) {
            return Err(super::invalid("module_size_px outside 1..16"));
        }
        if !(0..=32).contains(&self.margin_num_modules) {
            return Err(super::invalid("margin_num_modules outside 0..32"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_qr_code", self, data, max, |input, args| {
            GenerateQRCodeOp.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_qr_code",3480,super::Bytes,super::Bytes).with_metadata(info!("image","Generates a Quick Response (QR) code from the input text.",["图像"],"Chef","text"))}
