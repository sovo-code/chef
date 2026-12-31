use super::*;
use std::io::{self, Write};

mod alphabets;
mod analysis;
mod archives;
mod base10;
mod byte_formats;
mod calendar;
mod charsets;
mod checksums;
mod control;
mod dates;
mod digests;
mod files;
mod indicators;
mod interchange;
mod language;
mod lines;
mod measurements;
mod metrics;
mod numbers;
mod octets;
mod packets;
mod patterns;
mod raster;
mod records;
mod transcriptions;
mod transforms;
mod utilities;
mod webtext;

fn bad(e: impl ToString) -> serde_json::Value {
    error("INVALID_INPUT", e)
}
fn arg(e: impl ToString) -> serde_json::Value {
    error("INVALID_ARGUMENT", e)
}
fn utf8(data: &[u8]) -> Result<&str> {
    std::str::from_utf8(data).map_err(bad)
}
fn output(value: impl Into<Vec<u8>>, max: usize) -> Result<Vec<u8>> {
    let bytes = value.into();
    check(max, bytes.len())?;
    Ok(bytes)
}
struct Buffer {
    bytes: Vec<u8>,
    max: usize,
    write_failed: bool,
}
impl Buffer {
    fn new(max: usize) -> Self {
        Self {
            bytes: vec![],
            max,
            write_failed: false,
        }
    }
    fn push(&mut self, b: &[u8]) -> Result<()> {
        check(self.max, self.bytes.len().saturating_add(b.len()))?;
        self.bytes.extend_from_slice(b);
        Ok(())
    }
    fn json<T: Serialize>(&mut self, x: &T) -> Result<()> {
        let max = self.max;
        serde_json::to_writer(self, x).map_err(|e| {
            if e.is_io() {
                limit("output", max)
            } else {
                bad(e)
            }
        })
    }
}
impl Write for Buffer {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.write_failed || self.push(b).is_err() {
            self.write_failed = true;
            return Err(io::Error::other("Maximum output exceeded"));
        }
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn join<I: IntoIterator<Item = S>, S: AsRef<str>>(
    items: I,
    sep: &str,
    max: usize,
) -> Result<Vec<u8>> {
    let mut out = Buffer::new(max);
    for (i, s) in items.into_iter().enumerate() {
        if i > 0 {
            out.push(sep.as_bytes())?
        }
        out.push(s.as_ref().as_bytes())?
    }
    Ok(out.bytes)
}
fn encode_json<T: Serialize>(x: &T, max: usize) -> Result<Vec<u8>> {
    let mut b = Buffer::new(max);
    b.json(x)?;
    Ok(b.bytes)
}
