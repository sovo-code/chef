use super::*;
use flate2::{
    Compression, Decompress, FlushDecompress, Status,
    read::{GzEncoder, MultiGzDecoder, ZlibEncoder},
};
use std::io::Read;

simple_op!(
    Gzip,
    "gzip",
    info!(
        "compression",
        "Compress bytes into a gzip stream.",
        ["compress", "压缩"],
        "Hello",
        "text"
    ),
    190,
    Bytes,
    Bytes,
    |data: Vec<u8>, max| { bounded(GzEncoder::new(&data[..], Compression::default()), max) }
);
simple_op!(
    Gunzip,
    "gunzip",
    info!(
        "compression",
        "Decompress one or more gzip members.",
        ["decompress", "解压"],
        "1f8b080000000000020acb48cdc9c9070086a6103605000000",
        "hex"
    ),
    200,
    Bytes,
    Bytes,
    |data: Vec<u8>, max| { bounded(MultiGzDecoder::new(&data[..]), max) }
);
simple_op!(
    ZlibDeflate,
    "zlib_deflate",
    info!(
        "compression",
        "Compress bytes with a zlib wrapper.",
        ["compress", "压缩"],
        "Hello",
        "text"
    ),
    210,
    Bytes,
    Bytes,
    |data: Vec<u8>, max| bounded(ZlibEncoder::new(&data[..], Compression::default()), max)
);
simple_op!(
    ZlibInflate,
    "zlib_inflate",
    info!(
        "compression",
        "Decompress a complete zlib stream.",
        ["decompress", "解压"],
        "789ccb48cdc9c90700062c0215",
        "hex"
    ),
    220,
    Bytes,
    Bytes,
    inflate
);

pub(super) fn bounded(reader: impl Read, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| error("INVALID_INPUT", e))?;
    check(max, out.len())?;
    Ok(out)
}

// Require a complete stream including its checksum and reject trailing data.
fn inflate(data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    decompress(data, max, true)
}
pub(super) fn decompress(data: Vec<u8>, max: usize, wrapped: bool) -> Result<Vec<u8>> {
    let mut decoder = Decompress::new(wrapped);
    let mut out = Vec::new();
    let mut buffer = [0u8; 16384];
    loop {
        let offset = decoder.total_in() as usize;
        let n = buffer.len().min((max - out.len()).saturating_add(1));
        let status = decoder
            .decompress(&data[offset..], &mut buffer[..n], FlushDecompress::None)
            .map_err(|e| error("INVALID_INPUT", e))?;
        let produced = decoder.total_out() as usize - out.len();
        check(max, out.len() + produced)?;
        out.extend_from_slice(&buffer[..produced]);
        if status == Status::StreamEnd {
            if decoder.total_in() as usize != data.len() {
                return Err(error(
                    "INVALID_INPUT",
                    "Trailing bytes after compressed stream",
                ));
            }
            return Ok(out);
        }
        if offset == decoder.total_in() as usize && produced == 0 {
            return Err(error("INVALID_INPUT", "Incomplete compressed stream"));
        }
    }
}
