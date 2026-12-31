use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ExtractRgba {
    delimiter: String,
    include_alpha: bool,
}
impl Default for ExtractRgba {
    fn default() -> Self {
        Self {
            delimiter: String::from("\x2c"),
            include_alpha: true,
        }
    }
}
inventory::submit! {Registration::new::<ExtractRgba>("extract_rgba",2690,Bytes,Text).with_metadata(info!("image","List pixel components.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ExtractRgba {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        extract_rgba(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct GenerateImage {
    mode: Mode,
    #[schemars(range(min = 1, max = 64))]
    scale: u32,
    #[schemars(range(min = 1, max = 8192))]
    width: u32,
}
impl Default for GenerateImage {
    fn default() -> Self {
        Self {
            mode: Mode::Greyscale,
            scale: 8,
            width: 64,
        }
    }
}
inventory::submit! {Registration::new::<GenerateImage>("generate_image",2700,Bytes,Bytes).with_metadata(info!("image","Build a PNG from bytes.",["图像"],"ABC","text"))}
impl Operation for GenerateImage {
    fn validate(&self) -> Result<()> {
        if !(1..=64).contains(&self.scale) {
            return Err(arg("scale must be 1..64"));
        }
        if !(1..=8192).contains(&self.width) {
            return Err(arg("width must be 1..8192"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        generate_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RenderImage {
    input_format: Input,
}
impl Default for RenderImage {
    fn default() -> Self {
        Self {
            input_format: Input::Raw,
        }
    }
}
inventory::submit! {Registration::new::<RenderImage>("render_image",2710,Bytes,Text).with_metadata(info!("image","Return an inline HTML image tag.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for RenderImage {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        render_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FlipImage {
    axis: Axis,
}
impl Default for FlipImage {
    fn default() -> Self {
        Self {
            axis: Axis::Horizontal,
        }
    }
}
inventory::submit! {Registration::new::<FlipImage>("flip_image",2720,Bytes,Bytes).with_metadata(info!("image","Mirror pixels across an axis.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for FlipImage {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        flip_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct RotateImage {
    #[schemars(extend("multipleOf"=90))]
    degrees: i32,
}
impl Default for RotateImage {
    fn default() -> Self {
        Self { degrees: 90 }
    }
}
inventory::submit! {Registration::new::<RotateImage>("rotate_image",2730,Bytes,Bytes).with_metadata(info!("image","Rotate in quarter turns.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for RotateImage {
    fn validate(&self) -> Result<()> {
        if self.degrees % 90 != 0 {
            return Err(arg("Expected a multiple of 90 degrees"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        rotate_image(data, max, self)
    }
}
simple_op!(
    InvertImage,
    "invert_image",
    info!(
        "image",
        "Invert RGB channels.",
        ["图像"],
        "89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082",
        "hex"
    ),
    2740,
    Bytes,
    Bytes,
    invert_image
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ImageOpacity {
    #[schemars(range(min = 0, max = 100))]
    opacity: u8,
}
impl Default for ImageOpacity {
    fn default() -> Self {
        Self { opacity: 100 }
    }
}
inventory::submit! {Registration::new::<ImageOpacity>("image_opacity",2750,Bytes,Bytes).with_metadata(info!("image","Scale the alpha channel.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ImageOpacity {
    fn validate(&self) -> Result<()> {
        if !(0..=100).contains(&self.opacity) {
            return Err(arg("opacity must be 0..100"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        image_opacity(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ImageFilter {
    filter: Filter,
}
impl Default for ImageFilter {
    fn default() -> Self {
        Self {
            filter: Filter::Greyscale,
        }
    }
}
inventory::submit! {Registration::new::<ImageFilter>("image_filter",2760,Bytes,Bytes).with_metadata(info!("image","Apply greyscale or sepia.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ImageFilter {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        image_filter(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct ImageBrightnessContrast {
    #[schemars(range(min=-100,max=100))]
    brightness: i16,
    #[schemars(range(min=-100,max=100))]
    contrast: i16,
}
inventory::submit! {Registration::new::<ImageBrightnessContrast>("image_brightness_contrast",2770,Bytes,Bytes).with_metadata(info!("image","Adjust brightness and contrast.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ImageBrightnessContrast {
    fn validate(&self) -> Result<()> {
        if !(-100..=100).contains(&self.brightness) {
            return Err(arg("brightness must be -100..100"));
        }
        if !(-100..=100).contains(&self.contrast) {
            return Err(arg("contrast must be -100..100"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        image_brightness_contrast(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
struct ImageHueSaturationLightness {
    #[schemars(range(min=-360,max=360))]
    hue: i16,
    #[schemars(range(min=-100,max=100))]
    saturation: i16,
    #[schemars(range(min=-100,max=100))]
    lightness: i16,
}
inventory::submit! {Registration::new::<ImageHueSaturationLightness>("image_hue_saturation_lightness",2780,Bytes,Bytes).with_metadata(info!("image","Adjust hue, saturation and lightness.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ImageHueSaturationLightness {
    fn validate(&self) -> Result<()> {
        if !(-360..=360).contains(&self.hue) {
            return Err(arg("hue must be -360..360"));
        }
        if !(-100..=100).contains(&self.saturation) {
            return Err(arg("saturation must be -100..100"));
        }
        if !(-100..=100).contains(&self.lightness) {
            return Err(arg("lightness must be -100..100"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        image_hue_saturation_lightness(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ViewBitPlane {
    colour: Colour,
    #[schemars(range(min = 0, max = 7))]
    bit: u8,
}
impl Default for ViewBitPlane {
    fn default() -> Self {
        Self {
            colour: Colour::Red,
            bit: 0,
        }
    }
}
inventory::submit! {Registration::new::<ViewBitPlane>("view_bit_plane",2790,Bytes,Bytes).with_metadata(info!("image","Show one channel bit.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ViewBitPlane {
    fn validate(&self) -> Result<()> {
        if !(0..=7).contains(&self.bit) {
            return Err(arg("bit must be 0..7"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        view_bit_plane(data, max, self)
    }
}
simple_op!(
    NormaliseImage,
    "normalise_image",
    info!(
        "image",
        "Stretch channel levels.",
        ["图像"],
        "89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082",
        "hex"
    ),
    2800,
    Bytes,
    Bytes,
    normalise_image
);
simple_op!(
    DitherImage,
    "dither_image",
    info!(
        "image",
        "Apply ordered dithering.",
        ["图像"],
        "89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082",
        "hex"
    ),
    2810,
    Bytes,
    Bytes,
    dither_image
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CropImage {
    x: u32,
    y: u32,
    #[schemars(range(min = 1, max = 8192))]
    width: u32,
    #[schemars(range(min = 1, max = 8192))]
    height: u32,
    autocrop: bool,
}
impl Default for CropImage {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            width: 10,
            height: 10,
            autocrop: false,
        }
    }
}
inventory::submit! {Registration::new::<CropImage>("crop_image",2820,Bytes,Bytes).with_metadata(info!("image","Crop a rectangle.",["图像"],"89504e470d0a1a0a0000000d494844520000000a0000000a08060000008d32cfbd0000000e49444154789c6360180583130000019a00011d8256a80000000049454e44ae426082","hex"))}
impl Operation for CropImage {
    fn validate(&self) -> Result<()> {
        if !(1..=8192).contains(&self.width) {
            return Err(arg("width must be 1..8192"));
        }
        if !(1..=8192).contains(&self.height) {
            return Err(arg("height must be 1..8192"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        crop_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ResizeImage {
    #[schemars(range(min = 1, max = 8192))]
    width: u32,
    #[schemars(range(min = 1, max = 8192))]
    height: u32,
    unit: Unit,
    maintain_aspect_ratio: bool,
    algorithm: Kernel,
}
impl Default for ResizeImage {
    fn default() -> Self {
        Self {
            width: 100,
            height: 100,
            unit: Unit::Pixels,
            maintain_aspect_ratio: false,
            algorithm: Kernel::Bilinear,
        }
    }
}
inventory::submit! {Registration::new::<ResizeImage>("resize_image",2830,Bytes,Bytes).with_metadata(info!("image","Resize pixels or percentages.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ResizeImage {
    fn validate(&self) -> Result<()> {
        if !(1..=8192).contains(&self.width) {
            return Err(arg("width must be 1..8192"));
        }
        if !(1..=8192).contains(&self.height) {
            return Err(arg("height must be 1..8192"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        resize_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ContainImage {
    #[schemars(range(min = 1, max = 8192))]
    width: u32,
    #[schemars(range(min = 1, max = 8192))]
    height: u32,
    horizontal: Horizontal,
    vertical: Vertical,
    algorithm: Kernel,
    opaque: bool,
}
impl Default for ContainImage {
    fn default() -> Self {
        Self {
            width: 100,
            height: 100,
            horizontal: Horizontal::Center,
            vertical: Vertical::Middle,
            algorithm: Kernel::Bilinear,
            opaque: true,
        }
    }
}
inventory::submit! {Registration::new::<ContainImage>("contain_image",2840,Bytes,Bytes).with_metadata(info!("image","Fit inside a padded canvas.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ContainImage {
    fn validate(&self) -> Result<()> {
        if !(1..=8192).contains(&self.width) {
            return Err(arg("width must be 1..8192"));
        }
        if !(1..=8192).contains(&self.height) {
            return Err(arg("height must be 1..8192"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        contain_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CoverImage {
    #[schemars(range(min = 1, max = 8192))]
    width: u32,
    #[schemars(range(min = 1, max = 8192))]
    height: u32,
    horizontal: Horizontal,
    vertical: Vertical,
    algorithm: Kernel,
}
impl Default for CoverImage {
    fn default() -> Self {
        Self {
            width: 100,
            height: 100,
            horizontal: Horizontal::Center,
            vertical: Vertical::Middle,
            algorithm: Kernel::Bilinear,
        }
    }
}
inventory::submit! {Registration::new::<CoverImage>("cover_image",2850,Bytes,Bytes).with_metadata(info!("image","Fill and crop a canvas.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for CoverImage {
    fn validate(&self) -> Result<()> {
        if !(1..=8192).contains(&self.width) {
            return Err(arg("width must be 1..8192"));
        }
        if !(1..=8192).contains(&self.height) {
            return Err(arg("height must be 1..8192"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        cover_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct BlurImage {
    #[schemars(range(min = 1, max = 32))]
    amount: u8,
    method: Blur,
}
impl Default for BlurImage {
    fn default() -> Self {
        Self {
            amount: 5,
            method: Blur::Fast,
        }
    }
}
inventory::submit! {Registration::new::<BlurImage>("blur_image",2860,Bytes,Bytes).with_metadata(info!("image","Smooth pixels.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for BlurImage {
    fn validate(&self) -> Result<()> {
        if !(1..=32).contains(&self.amount) {
            return Err(arg("amount must be 1..32"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        blur_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct SharpenImage {
    #[schemars(range(min = 1, max = 32))]
    radius: u8,
    #[schemars(range(min = 0, max = 10))]
    amount: f32,
    #[schemars(range(min = 0, max = 100))]
    threshold: u8,
}
impl Default for SharpenImage {
    fn default() -> Self {
        Self {
            radius: 2,
            amount: 1.0,
            threshold: 10,
        }
    }
}
inventory::submit! {Registration::new::<SharpenImage>("sharpen_image",2870,Bytes,Bytes).with_metadata(info!("image","Apply unsharp masking.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for SharpenImage {
    fn validate(&self) -> Result<()> {
        if !(1..=32).contains(&self.radius) {
            return Err(arg("radius must be 1..32"));
        }
        if !(0.0..=10.0).contains(&self.amount) {
            return Err(arg("amount must be 0..10"));
        }
        if !(0..=100).contains(&self.threshold) {
            return Err(arg("threshold must be 0..100"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        sharpen_image(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ConvertImageFormat {
    format: Format,
    #[schemars(range(min = 1, max = 100))]
    quality: u8,
}
impl Default for ConvertImageFormat {
    fn default() -> Self {
        Self {
            format: Format::Jpeg,
            quality: 80,
        }
    }
}
inventory::submit! {Registration::new::<ConvertImageFormat>("convert_image_format",2880,Bytes,Bytes).with_metadata(info!("image","Transcode raster data.",["图像"],"89504e470d0a1a0a0000000d4948445200000002000000010806000000f4227f8a0000000e49444154789c63f8cfc0f01f040110f803fd4e95c16f0000000049454e44ae426082","hex"))}
impl Operation for ConvertImageFormat {
    fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.quality) {
            return Err(arg("quality must be 1..100"));
        }
        Ok(())
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        convert_image_format(data, max, self)
    }
}

use image::{
    ExtendedColorType, ImageEncoder, ImageFormat, ImageReader, Rgba, RgbaImage, imageops as ops,
};
use std::io::Cursor;
macro_rules! options{($name:ident {$($v:ident=$s:literal),+})=>{
#[derive(Serialize,Deserialize,JsonSchema,Clone,Copy)]
enum $name{$(#[serde(rename=$s)] $v),+}
}}
options!(Mode{Greyscale="Greyscale",Rg="RG",Rgb="RGB",Rgba="RGBA",Bits="Bits"});
options!(Input{Raw="Raw",Base64="Base64",Hex="Hex"});
options!(Format{Jpeg="JPEG",Png="PNG",Bmp="BMP"});
options!(Axis{Horizontal="Horizontal",Vertical="Vertical"});
options!(Filter{Greyscale="Greyscale",Sepia="Sepia"});
options!(Colour{Red="Red",Green="Green",Blue="Blue",Alpha="Alpha"});
options!(Unit{Pixels="Pixels",Percent="Percent"});
options!(Horizontal{Left="Left",Center="Center",Right="Right"});
options!(Vertical{Top="Top",Middle="Middle",Bottom="Bottom"});
options!(Kernel{Nearest="Nearest Neighbour",Bilinear="Bilinear",Bicubic="Bicubic",Lanczos="Lanczos3"});
options!(Blur{Fast="Fast",Gaussian="Gaussian"});
impl Kernel {
    fn mode(self) -> ops::FilterType {
        use ops::FilterType::*;
        match self {
            Self::Nearest => Nearest,
            Self::Bilinear => Triangle,
            Self::Bicubic => CatmullRom,
            Self::Lanczos => Lanczos3,
        }
    }
}

fn bounds(w: u32, h: u32) -> Result<()> {
    if w == 0 || h == 0 {
        return Err(bad("Empty image"));
    }
    if w > 8192 || h > 8192 || w * h > 8_388_608 {
        return Err(limit("image pixels", 8_388_608));
    }
    Ok(())
}
fn read_image(d: &[u8]) -> Result<RgbaImage> {
    let reader = || {
        ImageReader::new(Cursor::new(d))
            .with_guessed_format()
            .map_err(bad)
    };
    let (w, h) = reader()?.into_dimensions().map_err(bad)?;
    bounds(w, h)?;
    let mut r = reader()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(128 << 20);
    r.limits(limits);
    let img = r.decode().map_err(bad)?;
    bounds(img.width(), img.height())?;
    Ok(img.into_rgba8())
}
fn encode(img: RgbaImage, m: usize, fmt: Format, q: u8) -> Result<Vec<u8>> {
    let (w, h) = img.dimensions();
    let mut out = Buffer::new(m);
    let res = match fmt {
        Format::Png => image::codecs::png::PngEncoder::new(&mut out).write_image(
            &img,
            w,
            h,
            ExtendedColorType::Rgba8,
        ),
        Format::Bmp => image::codecs::bmp::BmpEncoder::new(&mut out).encode(
            &img,
            w,
            h,
            ExtendedColorType::Rgba8,
        ),
        Format::Jpeg => {
            let rgb = image::DynamicImage::ImageRgba8(img).into_rgb8();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, q).encode(
                &rgb,
                w,
                h,
                ExtendedColorType::Rgb8,
            )
        }
    };
    // Some encoders finish the trailer in Drop and discard the last I/O error.
    if out.write_failed {
        return Err(limit("output", m));
    }
    res.map_err(|e| {
        if matches!(e, image::ImageError::IoError(_)) {
            limit("output", m)
        } else {
            bad(e)
        }
    })?;
    Ok(out.bytes)
}
fn png(img: RgbaImage, m: usize) -> Result<Vec<u8>> {
    encode(img, m, Format::Png, 80)
}
fn convert_image_format(d: Vec<u8>, m: usize, a: &ConvertImageFormat) -> Result<Vec<u8>> {
    encode(read_image(&d)?, m, a.format, a.quality)
}
fn extract_rgba(d: Vec<u8>, m: usize, a: &ExtractRgba) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    let mut out = Buffer::new(m);
    let mut buf = String::new();
    use std::fmt::Write;
    for (i, b) in img.iter().enumerate() {
        if !a.include_alpha && i % 4 == 3 {
            continue;
        }
        if i > 0 {
            out.push(a.delimiter.as_bytes())?
        }
        buf.clear();
        write!(buf, "{b}").unwrap();
        out.push(buf.as_bytes())?
    }
    Ok(out.bytes)
}
fn render_image(d: Vec<u8>, m: usize, a: &RenderImage) -> Result<Vec<u8>> {
    if d.is_empty() {
        return Ok(vec![]);
    }
    let raw = match a.input_format {
        Input::Raw => d,
        Input::Base64 => STANDARD.decode(utf8(&d)?.trim()).map_err(bad)?,
        Input::Hex => hex::decode(utf8(&d)?.split_whitespace().collect::<String>()).map_err(bad)?,
    };
    let mime = match image::guess_format(&raw).map_err(bad)? {
        ImageFormat::Png => "png",
        ImageFormat::Jpeg => "jpeg",
        ImageFormat::Gif => "gif",
        ImageFormat::Bmp => "bmp",
        ImageFormat::WebP => "webp",
        _ => return Err(bad("Unsupported image format")),
    };
    read_image(&raw)?;
    check(m, raw.len().div_ceil(3) * 4)?;
    output(
        format!(
            "<img src='data:image/{mime};base64,{}'>",
            STANDARD.encode(raw)
        ),
        m,
    )
}
fn generate_image(d: Vec<u8>, m: usize, a: &GenerateImage) -> Result<Vec<u8>> {
    let channels = match a.mode {
        Mode::Bits | Mode::Greyscale => 1,
        Mode::Rg => 2,
        Mode::Rgb => 3,
        Mode::Rgba => 4,
    };
    if d.is_empty() || !d.len().is_multiple_of(channels) {
        return Err(bad("Expected complete pixels"));
    }
    let bits = matches!(a.mode, Mode::Bits);
    let count = d.len() / channels * if bits { 8 } else { 1 };
    let h = u32::try_from(count.div_ceil(a.width as usize)).map_err(bad)?;
    bounds(a.width, h)?;
    bounds(a.width * a.scale, h * a.scale)?;
    let img = RgbaImage::from_fn(a.width * a.scale, h * a.scale, |x, y| {
        let i = (y / a.scale * a.width + x / a.scale) as usize;
        if i >= count {
            return Rgba([0; 4]);
        }
        if bits {
            let v = if d[i / 8] & (128 >> (i % 8)) == 0 {
                255
            } else {
                0
            };
            return Rgba([v, v, v, 255]);
        }
        let p = &d[i * channels..];
        let mut rgb = [0, 0, 0, 255];
        if channels == 1 {
            rgb[..3].fill(p[0])
        } else {
            rgb[..channels].copy_from_slice(&p[..channels])
        }
        Rgba(rgb)
    });
    png(img, m)
}
fn flip_image(d: Vec<u8>, m: usize, a: &FlipImage) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    png(
        match a.axis {
            Axis::Horizontal => ops::flip_horizontal(&img),
            Axis::Vertical => ops::flip_vertical(&img),
        },
        m,
    )
}
fn rotate_image(d: Vec<u8>, m: usize, a: &RotateImage) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    png(
        match a.degrees.rem_euclid(360) {
            90 => ops::rotate270(&img),
            180 => ops::rotate180(&img),
            270 => ops::rotate90(&img),
            _ => img,
        },
        m,
    )
}
fn mutate(d: Vec<u8>, m: usize, mut f: impl FnMut(&mut [u8; 4])) -> Result<Vec<u8>> {
    let mut img = read_image(&d)?;
    for p in img.pixels_mut() {
        f(&mut p.0)
    }
    png(img, m)
}
fn invert_image(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    mutate(d, m, |p| {
        for x in &mut p[..3] {
            *x = 255 - *x
        }
    })
}
fn image_opacity(d: Vec<u8>, m: usize, a: &ImageOpacity) -> Result<Vec<u8>> {
    mutate(d, m, |p| {
        p[3] = (u16::from(p[3]) * u16::from(a.opacity) / 100) as u8
    })
}
fn image_filter(d: Vec<u8>, m: usize, a: &ImageFilter) -> Result<Vec<u8>> {
    mutate(d, m, |p| {
        let [r, g, b, _] = p.map(f32::from);
        match a.filter {
            Filter::Greyscale => p[..3].fill((0.2126 * r + 0.7152 * g + 0.0722 * b) as u8),
            Filter::Sepia => {
                p[0] = (0.393 * r + 0.769 * g + 0.189 * b) as u8;
                p[1] = (0.349 * r + 0.686 * g + 0.168 * b) as u8;
                p[2] = (0.272 * r + 0.534 * g + 0.131 * b) as u8;
            }
        }
    })
}
fn image_brightness_contrast(d: Vec<u8>, m: usize, a: &ImageBrightnessContrast) -> Result<Vec<u8>> {
    let b = a.brightness as f32 / 100.;
    let c = a.contrast as f32 / 100.;
    mutate(d, m, |p| {
        for x in &mut p[..3] {
            let v = *x as f32;
            let y = if b < 0. {
                v * (1. + b)
            } else {
                v + (255. - v) * b
            };
            *x = ((y - 127.5) * (1. + c) / (1. - c).max(0.00001) + 127.5).round() as u8
        }
    })
}
fn image_hue_saturation_lightness(
    d: Vec<u8>,
    m: usize,
    a: &ImageHueSaturationLightness,
) -> Result<Vec<u8>> {
    mutate(d, m, |p| {
        let [r, g, b, _] = p.map(|v| v as f32 / 255.);
        let hi = r.max(g).max(b);
        let lo = r.min(g).min(b);
        let diff = hi - lo;
        let l = (hi + lo) * 0.5;
        let (h, s) = if diff == 0. {
            (0., 0.)
        } else {
            let hue = if hi == r {
                (g - b) / diff
            } else if hi == g {
                2. + (b - r) / diff
            } else {
                4. + (r - g) / diff
            };
            (hue, diff / (1. - (2. * l - 1.).abs()))
        };
        let h = (h + a.hue as f32 / 60.).rem_euclid(6.);
        let s = (s + a.saturation as f32 / 100.).clamp(0., 1.);
        let l = (l + a.lightness as f32 / 100.).clamp(0., 1.);
        for (i, k) in [0., 8., 4.].into_iter().enumerate() {
            let k = (k + h * 2.) % 12.;
            let v = l - s * l.min(1. - l) * (k - 3.).min(9. - k).clamp(-1., 1.);
            p[i] = (v * 255.).round() as u8
        }
    })
}
fn view_bit_plane(d: Vec<u8>, m: usize, a: &ViewBitPlane) -> Result<Vec<u8>> {
    mutate(d, m, |p| {
        let v = if p[a.colour as usize] & (1 << a.bit) != 0 {
            0
        } else {
            255
        };
        *p = [v, v, v, 255]
    })
}
fn normalise_image(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut img = read_image(&d)?;
    for i in 0..3 {
        let (lo, hi) = img
            .pixels()
            .fold((255u8, 0u8), |(l, h), p| (l.min(p[i]), h.max(p[i])));
        if hi > lo {
            for p in img.pixels_mut() {
                p[i] = (u16::from(p[i] - lo) * 255 / u16::from(hi - lo)) as u8
            }
        }
    }
    png(img, m)
}
fn dither_image(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut img = read_image(&d)?;
    for (x, y, p) in img.enumerate_pixels_mut() {
        let k =
            [1, 9, 3, 11, 13, 5, 15, 7, 4, 12, 2, 10, 16, 8, 14, 6][((y % 4) * 4 + x % 4) as usize];
        for v in &mut p.0[..3] {
            *v = v.saturating_add(k)
        }
    }
    png(img, m)
}

fn crop_image(d: Vec<u8>, m: usize, a: &CropImage) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    let (w, h) = img.dimensions();
    let (x, y, cw, ch) = if a.autocrop {
        let bg = img[(0, 0)];
        let (mut l, mut t, mut r, mut b) = (w, h, 0, 0);
        for (x, y, p) in img.enumerate_pixels() {
            if *p != bg {
                l = l.min(x);
                r = r.max(x);
                t = t.min(y);
                b = b.max(y)
            }
        }
        if l == w {
            return png(img, m);
        }
        (l, t, r - l + 1, b - t + 1)
    } else {
        (a.x, a.y, a.width, a.height)
    };
    if x.saturating_add(cw) > w || y.saturating_add(ch) > h {
        return Err(bad("Crop outside image"));
    }
    png(ops::crop_imm(&img, x, y, cw, ch).to_image(), m)
}
fn resize(img: &RgbaImage, w: u32, h: u32, k: Kernel) -> Result<RgbaImage> {
    bounds(w, h)?;
    bounds(img.width(), h)?;
    Ok(ops::resize(img, w, h, k.mode()))
}
fn resize_image(d: Vec<u8>, m: usize, a: &ResizeImage) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    let (w, h) = img.dimensions();
    let (mut x, mut y) = (a.width, a.height);
    if matches!(a.unit, Unit::Percent) {
        x = (x * w + 50) / 100;
        y = (y * h + 50) / 100
    }
    if a.maintain_aspect_ratio {
        y = ((x as f64 * h as f64 / w as f64).round() as u32).max(1)
    }
    png(resize(&img, x, y, a.algorithm)?, m)
}
fn align(spare: u32, align: usize) -> u32 {
    spare * align as u32 / 2
}
struct Fit {
    width: u32,
    height: u32,
    x: Horizontal,
    y: Vertical,
    k: Kernel,
}
impl Fit {
    fn fit(&self, d: Vec<u8>, m: usize, pad: Option<bool>) -> Result<Vec<u8>> {
        let img = read_image(&d)?;
        let (w, h) = (self.width, self.height);
        bounds(w, h)?;
        let (x, y) = (
            w as f64 / img.width() as f64,
            h as f64 / img.height() as f64,
        );
        let s = if pad.is_some() { x.min(y) } else { x.max(y) };
        let (rw, rh) = (
            (s * img.width() as f64).round() as u32,
            (s * img.height() as f64).round() as u32,
        );
        let (rw, rh) = (rw.max(1), rh.max(1));
        let small = resize(&img, rw, rh, self.k)?;
        let x = align(w.abs_diff(rw), self.x as usize);
        let y = align(h.abs_diff(rh), self.y as usize);
        if let Some(opaque) = pad {
            let mut dst =
                RgbaImage::from_pixel(w, h, Rgba([0, 0, 0, if opaque { 255 } else { 0 }]));
            if opaque {
                ops::overlay(&mut dst, &small, x.into(), y.into())
            } else {
                ops::replace(&mut dst, &small, x.into(), y.into())
            }
            png(dst, m)
        } else {
            png(ops::crop_imm(&small, x, y, w, h).to_image(), m)
        }
    }
}
fn contain_image(d: Vec<u8>, m: usize, a: &ContainImage) -> Result<Vec<u8>> {
    Fit {
        width: a.width,
        height: a.height,
        x: a.horizontal,
        y: a.vertical,
        k: a.algorithm,
    }
    .fit(d, m, Some(a.opaque))
}
fn cover_image(d: Vec<u8>, m: usize, a: &CoverImage) -> Result<Vec<u8>> {
    Fit {
        width: a.width,
        height: a.height,
        x: a.horizontal,
        y: a.vertical,
        k: a.algorithm,
    }
    .fit(d, m, None)
}
fn blur_image(d: Vec<u8>, m: usize, a: &BlurImage) -> Result<Vec<u8>> {
    let img = read_image(&d)?;
    let s = a.amount as f32;
    png(
        match a.method {
            Blur::Fast => ops::fast_blur(&img, s),
            Blur::Gaussian => ops::blur(&img, s),
        },
        m,
    )
}
fn sharpen_image(d: Vec<u8>, m: usize, a: &SharpenImage) -> Result<Vec<u8>> {
    let mut img = read_image(&d)?;
    let blur = ops::blur(&img, a.radius as f32);
    for (p, q) in img.pixels_mut().zip(blur.pixels()) {
        for i in 0..3 {
            let delta = p[i] as f32 - q[i] as f32;
            if delta.abs() > a.threshold as f32 {
                p[i] = (p[i] as f32 + delta * a.amount).round() as u8
            }
        }
    }
    png(img, m)
}
