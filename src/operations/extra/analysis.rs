use super::*;
simple_op!(
    RawDeflate,
    "raw_deflate",
    info!(
        "compression",
        "Compress data as raw DEFLATE without a wrapper.",
        ["压缩"],
        "hello",
        "text"
    ),
    710,
    Bytes,
    Bytes,
    raw_deflate
);
simple_op!(
    RawInflate,
    "raw_inflate",
    info!(
        "compression",
        "Decode one complete raw DEFLATE stream.",
        ["解压"],
        "cb48cdc9c90700",
        "hex"
    ),
    720,
    Bytes,
    Bytes,
    raw_inflate
);
simple_op!(
    DetectFileType,
    "detect_file_type",
    info!(
        "analysis",
        "Identify common file signatures and text formats locally.",
        ["文件类型"],
        "%PDF-1.7",
        "text"
    ),
    730,
    Bytes,
    Text,
    detect_file_type
);
simple_op!(
    Entropy,
    "entropy",
    info!(
        "analysis",
        "Compute Shannon entropy in bits per byte.",
        ["熵"],
        "ab",
        "text"
    ),
    740,
    Bytes,
    Text,
    entropy
);
simple_op!(
    FrequencyDistribution,
    "frequency_distribution",
    info!(
        "analysis",
        "Count byte frequencies using hex keys.",
        ["频率"],
        "aba",
        "text"
    ),
    750,
    Bytes,
    Text,
    frequency_distribution
);
simple_op!(
    ByteLength,
    "byte_length",
    info!(
        "analysis",
        "Return the input length in bytes.",
        ["字节数"],
        "你好",
        "text"
    ),
    760,
    Bytes,
    Text,
    byte_length
);
simple_op!(
    InspectBytes,
    "inspect_bytes",
    info!(
        "analysis",
        "Summarize file type, byte count, UTF-8 validity, lines and entropy.",
        ["概览"],
        "abc",
        "text"
    ),
    800,
    Bytes,
    Text,
    inspect_bytes
);

fn raw_deflate(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    compression::bounded(
        flate2::read::DeflateEncoder::new(d.as_slice(), flate2::Compression::default()),
        m,
    )
}
fn raw_inflate(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    compression::decompress(d, m, false)
}
pub(super) fn signature(d: &[u8]) -> Option<&'static str> {
    for (magic, name) in [
        (b"\x89PNG\r\n\x1a\n".as_slice(), "image/png"),
        (b"%PDF-", "application/pdf"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"PK\x03\x04", "application/zip"),
        (b"PK\x05\x06", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
        (b"\x7fELF", "application/x-elf"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"fLaC", "audio/flac"),
        (b"OggS", "application/ogg"),
    ] {
        if d.starts_with(magic) {
            return Some(name);
        }
    }
    if d.starts_with(b"RIFF") && d.get(8..12) == Some(b"WEBP") {
        return Some("image/webp");
    }
    None
}
fn mime(d: &[u8]) -> &'static str {
    if let Some(name) = signature(d) {
        return name;
    }
    if let Ok(s) = std::str::from_utf8(d) {
        if s.trim_start().starts_with(['{', '['])
            && serde_json::from_str::<serde::de::IgnoredAny>(s).is_ok()
        {
            return "application/json";
        }
        if !s.chars().any(|c| c.is_control() && !c.is_whitespace()) {
            return "text/plain";
        }
    }
    "application/octet-stream"
}
fn detect_file_type(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(mime(&d), m)
}
pub(super) fn counts(d: &[u8]) -> [usize; 256] {
    let mut a = [0; 256];
    for &b in d {
        a[b as usize] += 1
    }
    a
}
fn shannon(d: &[u8]) -> f64 {
    counts(d).into_iter().filter(|&n| n > 0).fold(0., |acc, n| {
        let p = n as f64 / d.len() as f64;
        acc - p * p.log2()
    })
}
fn entropy(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(format!("{:.6}", shannon(&d)), m)
}
fn frequency_distribution(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let map = counts(&d)
        .into_iter()
        .enumerate()
        .filter(|&(_, n)| n > 0)
        .map(|(i, n)| (format!("{i:02x}"), n))
        .collect::<std::collections::BTreeMap<_, _>>();
    encode_json(&map, m)
}
fn byte_length(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    output(d.len().to_string(), m)
}
fn inspect_bytes(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let lines = d.iter().filter(|&&b| b == b'\n').count()
        + usize::from(!d.is_empty() && !d.ends_with(b"\n"));
    encode_json(
        &serde_json::json!({"bytes":d.len(),"mime":mime(&d),"utf8":std::str::from_utf8(&d).is_ok(),"lines":lines,"entropy":(shannon(&d)*1e6).round()/1e6}),
        m,
    )
}
