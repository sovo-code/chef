use super::*;
use data_encoding::BASE32;
simple_op!(
    ToBase32,
    "to_base32",
    info!(
        "encoding",
        "Encode bytes using padded Base32.",
        ["encode", "编码"],
        "foobar",
        "text"
    ),
    70,
    Bytes,
    Text,
    encode32
);
simple_op!(
    FromBase32,
    "from_base32",
    info!(
        "encoding",
        "Decode uppercase Base32 to bytes.",
        ["decode", "解码"],
        "MZXW6YTBOI======",
        "text"
    ),
    80,
    Bytes,
    Bytes,
    decode32
);
simple_op!(
    UrlEncode,
    "url_encode",
    info!(
        "encoding",
        "Percent-encode bytes for a URI component.",
        ["percent", "uri", "编码"],
        "a+b c",
        "text"
    ),
    90,
    Bytes,
    Text,
    escape
);
simple_op!(
    UrlDecode,
    "url_decode",
    info!(
        "encoding",
        "Decode percent escapes and preserve literal plus signs.",
        ["percent", "uri", "解码"],
        "a%2Bb%20c",
        "text"
    ),
    100,
    Bytes,
    Bytes,
    unescape
);

fn encode32(data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    check(max, data.len().div_ceil(5).saturating_mul(8))?;
    Ok(BASE32.encode(&data).into_bytes())
}
fn decode32(mut data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    data.retain(|c| !c.is_ascii_whitespace());
    let digits = data.iter().position(|&c| c == b'=').unwrap_or(data.len());
    if data[digits..].len() > 6 || data[digits..].iter().any(|&c| c != b'=') {
        return Err(error("INVALID_INPUT", "Invalid Base32 padding"));
    }
    check(max, digits.saturating_mul(5) / 8)?;
    BASE32.decode(&data).map_err(|e| error("INVALID_INPUT", e))
}
fn unreserved(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"-._~".contains(&c)
}
fn escape(data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let extra = data
        .iter()
        .filter(|&&c| !unreserved(c))
        .count()
        .saturating_mul(2);
    let mut out = Vec::with_capacity(check(max, data.len().saturating_add(extra))?);
    for c in data {
        if unreserved(c) {
            out.push(c)
        } else {
            out.extend_from_slice(&[b'%', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]])
        }
    }
    Ok(out)
}
fn unescape(mut data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
    let (mut read, mut write) = (0, 0);
    while read < data.len() {
        check(max, write + 1)?;
        if data[read] == b'%' {
            let mut byte = [0u8; 1];
            let valid = data
                .get(read + 1..read + 3)
                .is_some_and(|pair| hex::decode_to_slice(pair, &mut byte).is_ok());
            if !valid {
                return Err(error(
                    "INVALID_INPUT",
                    format!("Invalid percent escape at byte {read}"),
                ));
            }
            data[write] = byte[0];
            read += 3;
        } else {
            data[write] = data[read];
            read += 1;
        }
        write += 1;
    }
    data.truncate(write);
    Ok(data)
}
