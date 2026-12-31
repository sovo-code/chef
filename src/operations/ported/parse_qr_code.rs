// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Parse QR Code operation.
 * -----------------------------------------------------------------------------
 */

use super::{Failure, Param};

/// Parse QR Code operation
struct ParseQRCode;

impl ParseQRCode {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        if input.is_empty() {
            return Err(Failure::InvalidInput("No input".to_string()));
        }

        // Validate that it's an image
        let image = image::load_from_memory(&input)
            .map_err(|e| Failure::InvalidInput(format!("Invalid image: {}", e)))?;
        let normalise = args.first().and_then(Param::as_bool).unwrap_or(false);
        let grayscale = if normalise {
            image.adjust_contrast(25.0).to_luma8()
        } else {
            image.to_luma8()
        };
        let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(
            grayscale.width() as usize,
            grayscale.height() as usize,
            |x, y| grayscale.get_pixel(x as u32, y as u32).0[0],
        );
        let grids = prepared.detect_grids();
        if grids.is_empty() {
            return Err(Failure::ProcessingError(
                "No QR code found in image".to_string(),
            ));
        }
        let decoded = grids
            .iter()
            .map(|grid| {
                grid.decode()
                    .map(|(_, content)| content)
                    .map_err(|error| Failure::ProcessingError(error.to_string()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(decoded.join("\n").into_bytes())
    }
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct Params {
    normalise_image: bool,
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("parse_qr_code", self, data, max, |input, args| {
            ParseQRCode.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("parse_qr_code",3490,super::Bytes,super::Text).with_metadata(info!("image","Reads an image file and attempts to detect and read a Quick Response (QR) code from the image. Normalise Image Attempts to normalise the image before parsing it to improve detection of a QR code.",["图像"],"89504e470d0a1a0a0000000d4948445200000091000000910800000000e6b305ff0000034d494441547801edc003a0245996c6f1ff77ee8dc8cca7724b63ae6ddbb66ddbb66ddbb66d698c9e964aaf9e323322eef976b76a7aa6873b6bd5af9aff5120f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f0582ff5920f89f052acf87f817194000e67ee27e0610ff22f3dc20f89f0582ff5920f89f0582ff59a0f282981740dccfdc4fdccf3c07f30288e70b82ff5920f89f0582ff5920f89f052a2f94780ee67909c000e20510cfc1bc6010fccf02c1ff2c10fccf02c1ff2c50f9771080b99ff9f783e07f1608fe6781e07f1608fe6781ca7f1c713ff36f05c1ff2c10fccf02c1ff2c10fccf029517cafc2b18403c2ff32283e07f1608fe6781e07f1608fe6781ca0b22fe1504609e97f8d781e07f1608fe6781e07f1608fe6701997f3bf11cccbf1f04ffb340f03f0b04ffb340f03f0b549e0f0198e720000388e76000713ff1c298fb09c03c3708fe6781e07f1608fe6781e07f169079610460fe15c47330cf4b00e6f982e07f1608fe6781e07f1608fe6781ca0b22ee2700038817c63c07f31c0460fe0510fccf02c1ff2c10fccf02c1ff2c50793ec47330cfc1dc4fdccf00e27ee67e023080790e0230cf0d82ff5920f89f0582ff5920f89f052a2f880104200003184000063080780ee67ee27e02302f0a08fe6781e07f1608fe6781e07f1690f9b713f73380b89fb99f000c209e97796e10fccf02c1ff2c10fccf02c1ff2c50793ec4bfc8bc00e67ee27e0230f7138079be20f89f0582ff5920f89f0582ff59a0f282981740dccf00021080b99fb89f01c473302f1804ffb340f03f0b04ffb340f03f0b545e28f11ccc7310cf4b3c2ff3bc04609e1b04ffb340f03f0b04ffb340f03f0b54fe1d0c205e34e24501c1ff2c10fccf02c1ff2c10fccf02957f2f0388e7655e00f38241f03f0b04ffb340f03f0b04ffb340e58532ff22713f713f733f0198fb997f0104ffb340f03f0b04ffb340f03f0b545e10f12f1280b99f00ccfdc4fd04600001184000e6b941f03f0b04ffb340f03f0b04ffb380ccff2810fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02c1ff2c10fccf02ff086137503ea31f2f030000000049454e44ae426082","hex"))}
