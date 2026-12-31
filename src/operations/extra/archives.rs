use super::*;
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Bzip2Compress {
    #[schemars(range(min = 1, max = 9))]
    block_size: u32,
    #[schemars(range(max = 250))]
    work_factor: u32,
}
impl Default for Bzip2Compress {
    fn default() -> Self {
        Self {
            block_size: 9,
            work_factor: 30,
        }
    }
}
inventory::submit! {Registration::new::<Bzip2Compress>("bzip2_compress",1560,Bytes,Bytes).with_metadata(info!("compression","Create a bzip2 stream in memory.",["压缩"],"hello","text"))}
impl Operation for Bzip2Compress {
    fn validate(&self) -> Result<()> {
        if (1..=9).contains(&self.block_size) && self.work_factor <= 250 {
            Ok(())
        } else {
            Err(arg("Invalid bzip2 parameters"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        bzip2_compress(data, max, self)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Bzip2Decompress {
    low_memory: bool,
}

inventory::submit! {Registration::new::<Bzip2Decompress>("bzip2_decompress",1570,Bytes,Bytes).with_metadata(info!("compression","Read bounded data from a bzip2 stream.",["解压"],"425a68393141592653591931653d00000081000244a000219a68334d07338bb9229c28480c98b29e80","hex"))}
impl Operation for Bzip2Decompress {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        bzip2_decompress(data, max, self)
    }
}
simple_op!(
    Lz4Compress,
    "lz4_compress",
    info!(
        "compression",
        "Create a lz4 stream in memory.",
        ["压缩"],
        "hello",
        "text"
    ),
    1580,
    Bytes,
    Bytes,
    lz4_compress
);
simple_op!(
    Lz4Decompress,
    "lz4_decompress",
    info!(
        "compression",
        "Read bounded data from a lz4 stream.",
        ["解压"],
        "04224d186040820500008068656c6c6f00000000",
        "hex"
    ),
    1590,
    Bytes,
    Bytes,
    lz4_decompress
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct LzmaCompress {
    #[schemars(range(max = 6))]
    level: u32,
}
impl Default for LzmaCompress {
    fn default() -> Self {
        Self { level: 3 }
    }
}
inventory::submit! {Registration::new::<LzmaCompress>("lzma_compress",1600,Bytes,Bytes).with_metadata(info!("compression","Create a lzma stream in memory.",["压缩"],"hello","text"))}
impl Operation for LzmaCompress {
    fn validate(&self) -> Result<()> {
        if self.level <= 6 {
            Ok(())
        } else {
            Err(arg("Compression level exceeds 6"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        lzma_compress(data, max, self)
    }
}
simple_op!(
    LzmaDecompress,
    "lzma_decompress",
    info!(
        "compression",
        "Read bounded data from a lzma stream.",
        ["解压"],
        "5d00008000ffffffffffffffff00341949ee8e6821ffffffb9e00000",
        "hex"
    ),
    1610,
    Bytes,
    Bytes,
    lzma_decompress
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Zip {
    filename: String,
    comment: String,
    #[schemars(length(max = 0))]
    password: String,
    method: ZipMethod,
}
impl Default for Zip {
    fn default() -> Self {
        Self {
            filename: "file.txt".into(),
            comment: String::new(),
            password: String::new(),
            method: ZipMethod::Deflate,
        }
    }
}
inventory::submit! {Registration::new::<Zip>("zip",1620,Bytes,Bytes).with_metadata(info!("compression","Create a zip stream in memory.",["压缩"],"hello","text"))}
impl Operation for Zip {
    fn validate(&self) -> Result<()> {
        safe_name(&self.filename)?;
        if self.comment.len() > 65535 {
            return Err(arg("ZIP comment exceeds 65535 bytes"));
        }
        no_password(&self.password)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        zip(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Unzip {
    #[schemars(length(max = 0))]
    password: String,
    verify: bool,
    member: String,
}
impl Default for Unzip {
    fn default() -> Self {
        Self {
            password: String::new(),
            verify: true,
            member: String::new(),
        }
    }
}
inventory::submit! {Registration::new::<Unzip>("unzip",1630,Bytes,Bytes).with_metadata(info!("compression","Read bounded data from a zip stream.",["解压"],"504b03041400000000000000210086a6103605000000050000000800000066696c652e74787468656c6c6f504b010214001400000000000000210086a61036050000000500000008000000000000000000000080010000000066696c652e747874504b05060000000001000100360000002b0000000000","hex"))}
impl Operation for Unzip {
    fn validate(&self) -> Result<()> {
        no_password(&self.password)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        unzip(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Tar {
    filename: String,
}
impl Default for Tar {
    fn default() -> Self {
        Self {
            filename: "file.txt".into(),
        }
    }
}
inventory::submit! {Registration::new::<Tar>("tar",1640,Bytes,Bytes).with_metadata(info!("compression","Create a tar stream in memory.",["压缩"],"hello","text"))}
impl Operation for Tar {
    fn validate(&self) -> Result<()> {
        safe_name(&self.filename)
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        tar(data, max, self)
    }
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Untar {
    member: String,
}

inventory::submit! {Registration::new::<Untar>("untar",1650,Bytes,Bytes).with_metadata(info!("compression","Read bounded data from a tar stream.",["解压"],"66696c652e74787400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003030303036343400303030303030300030303030303030003030303030303030303035003030303030303030303030003030373432300020300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000075737461720030300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000068656c6c6f00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000","hex"))}
impl Operation for Untar {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        untar(data, max, self)
    }
}

use compression::bounded;
use std::io::{Cursor, Read};
fn bzip2_compress(d: Vec<u8>, m: usize, a: &Bzip2Compress) -> Result<Vec<u8>> {
    let mut compressor = bzip2::Compress::new(bzip2::Compression::new(a.block_size), a.work_factor);
    bzip_stream(m, |buf| {
        let status = compressor
            .compress(
                &d[compressor.total_in() as usize..],
                buf,
                bzip2::Action::Finish,
            )
            .map_err(bad)?;
        Ok((status, compressor.total_in(), compressor.total_out()))
    })
}
fn bzip2_decompress(d: Vec<u8>, m: usize, a: &Bzip2Decompress) -> Result<Vec<u8>> {
    let mut decoder = bzip2::Decompress::new(a.low_memory);
    let decoded = bzip_stream(m, |buf| {
        let status = decoder
            .decompress(&d[decoder.total_in() as usize..], buf)
            .map_err(bad)?;
        Ok((status, decoder.total_in(), decoder.total_out()))
    })?;
    if decoder.total_in() != d.len() as u64 {
        return Err(bad("Trailing bzip2 bytes"));
    }
    Ok(decoded)
}
fn bzip_stream(
    max: usize,
    mut advance: impl FnMut(&mut [u8]) -> Result<(bzip2::Status, u64, u64)>,
) -> Result<Vec<u8>> {
    let mut buf = [0; 16384];
    let mut out = Buffer::new(max);
    let mut progress = (0, 0);
    loop {
        let (status, read, written) = advance(&mut buf)?;
        out.push(&buf[..(written - progress.1) as usize])?;
        if status == bzip2::Status::StreamEnd {
            return Ok(out.bytes);
        }
        if progress == (read, written) {
            return Err(bad("Incomplete bzip2 stream"));
        }
        progress = (read, written);
    }
}
fn lz4_compress(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut enc = lz4_flex::frame::FrameEncoder::new(vec![]);
    enc.write_all(&d).map_err(bad)?;
    output(enc.finish().map_err(bad)?, m)
}
fn lz4_decompress(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    if !d.starts_with(b"\x04\x22\x4d\x18") || d.len() < 11 || !d.ends_with(&[0; 4]) && d[4] & 4 == 0
    {
        return Err(bad("Invalid LZ4 frame"));
    }
    bounded(lz4_flex::frame::FrameDecoder::new(&d[..]), m)
}
fn lzma_compress(d: Vec<u8>, m: usize, a: &LzmaCompress) -> Result<Vec<u8>> {
    let options = lzma_rust2::LzmaOptions::with_preset(a.level);
    let mut enc = lzma_rust2::LzmaWriter::new_use_header(vec![], &options, None).map_err(bad)?;
    enc.write_all(&d).map_err(bad)?;
    output(enc.finish().map_err(bad)?, m)
}
fn lzma_decompress(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    bounded(
        lzma_rust2::LzmaReader::new_mem_limit(&d[..], 65536, None).map_err(bad)?,
        m,
    )
}
fn safe_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 100
        || name.contains(['/', '\\', ':', '\0'])
        || matches!(name, "." | "..")
    {
        return Err(arg("Expected a single file name of at most 100 bytes"));
    }
    Ok(())
}
fn no_password(p: &str) -> Result<()> {
    if p.is_empty() {
        Ok(())
    } else {
        Err(arg("Encrypted archives unsupported"))
    }
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum ZipMethod {
    Deflate,
    #[serde(rename = "None (Store)")]
    Store,
}
fn zip(d: Vec<u8>, m: usize, a: &Zip) -> Result<Vec<u8>> {
    let mut writer = ::zip::ZipWriter::new(Cursor::new(vec![]));
    writer.set_comment(a.comment.clone());
    let method = match a.method {
        ZipMethod::Deflate => ::zip::CompressionMethod::Deflated,
        ZipMethod::Store => ::zip::CompressionMethod::Stored,
    };
    writer
        .start_file(
            &a.filename,
            ::zip::write::SimpleFileOptions::default().compression_method(method),
        )
        .map_err(bad)?;
    writer.write_all(&d).map_err(bad)?;
    output(writer.finish().map_err(bad)?.into_inner(), m)
}
fn unzip(d: Vec<u8>, m: usize, a: &Unzip) -> Result<Vec<u8>> {
    let mut archive = ::zip::ZipArchive::new(Cursor::new(d)).map_err(bad)?;
    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(bad)?;
        if !entry.is_file() || (!a.member.is_empty() && entry.name() != a.member) {
            continue;
        }
        let size = entry.size();
        if size > m as u64 {
            return Err(limit("output", m));
        }
        let bytes = bounded(entry, m)?;
        if a.verify && bytes.len() as u64 != size {
            return Err(bad("Wrong ZIP member size"));
        }
        return Ok(bytes);
    }
    Err(bad("No matching ZIP file"))
}
fn tar(d: Vec<u8>, m: usize, a: &Tar) -> Result<Vec<u8>> {
    check(m, 1536 + d.len().div_ceil(512) * 512)?;
    let mut archive = ::tar::Builder::new(vec![]);
    let mut header = ::tar::Header::new_ustar();
    header.set_size(d.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(0);
    archive
        .append_data(&mut header, &a.filename, &d[..])
        .map_err(bad)?;
    output(archive.into_inner().map_err(bad)?, m)
}
fn untar(d: Vec<u8>, m: usize, a: &Untar) -> Result<Vec<u8>> {
    let mut archive = ::tar::Archive::new(&d[..]);
    for item in archive.entries().map_err(bad)? {
        let entry = item.map_err(bad)?;
        if !entry.header().entry_type().is_file()
            || (!a.member.is_empty() && entry.path_bytes().as_ref() != a.member.as_bytes())
        {
            continue;
        }
        let size = entry.size();
        if size > m as u64 {
            return Err(limit("output", m));
        }
        let bytes = bounded(entry.take(size), m)?;
        if bytes.len() as u64 != size {
            return Err(bad("Truncated TAR member"));
        }
        return Ok(bytes);
    }
    Err(bad("No matching TAR file"))
}
