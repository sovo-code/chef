use super::*;
simple_op!(
    Adler32Checksum,
    "adler32_checksum",
    info!(
        "analysis",
        "Calculate adler32 checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2130,
    Bytes,
    Text,
    adler32_checksum
);
simple_op!(
    Fletcher8Checksum,
    "fletcher8_checksum",
    info!(
        "analysis",
        "Calculate fletcher8 checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2140,
    Bytes,
    Text,
    fletcher8_checksum
);
simple_op!(
    Fletcher16Checksum,
    "fletcher16_checksum",
    info!(
        "analysis",
        "Calculate fletcher16 checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2150,
    Bytes,
    Text,
    fletcher16_checksum
);
simple_op!(
    Fletcher32Checksum,
    "fletcher32_checksum",
    info!(
        "analysis",
        "Calculate fletcher32 checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2160,
    Bytes,
    Text,
    fletcher32_checksum
);
simple_op!(
    Fletcher64Checksum,
    "fletcher64_checksum",
    info!(
        "analysis",
        "Calculate fletcher64 checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2170,
    Bytes,
    Text,
    fletcher64_checksum
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct CrcChecksum {
    algorithm: Algorithm,
}
impl Default for CrcChecksum {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::Iso,
        }
    }
}
inventory::submit! {Registration::new::<CrcChecksum>("crc_checksum",2180,Bytes,Text).with_metadata(info!("analysis","Calculate crc checksum on input data.",["校验"],"123456789","text"))}
impl Operation for CrcChecksum {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        crc_checksum(data, max, self)
    }
}
simple_op!(
    TcpIpChecksum,
    "tcp_ip_checksum",
    info!(
        "analysis",
        "Calculate tcp ip checksum on input data.",
        ["校验"],
        "123456789",
        "text"
    ),
    2190,
    Bytes,
    Text,
    tcp_ip_checksum
);
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct XorChecksum {
    #[schemars(range(min = 1, max = 65536))]
    blocksize: usize,
}
impl Default for XorChecksum {
    fn default() -> Self {
        Self { blocksize: 4 }
    }
}
inventory::submit! {Registration::new::<XorChecksum>("xor_checksum",2200,Bytes,Text).with_metadata(info!("analysis","Calculate xor checksum on input data.",["校验"],"123456789","text"))}
impl Operation for XorChecksum {
    fn validate(&self) -> Result<()> {
        if (1..=65536).contains(&self.blocksize) {
            Ok(())
        } else {
            Err(arg("Expected 1..65536 bytes"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        xor_checksum(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct LuhnChecksum {
    #[schemars(range(min=2,max=36),extend("multipleOf"=2))]
    radix: u32,
}
impl Default for LuhnChecksum {
    fn default() -> Self {
        Self { radix: 10 }
    }
}
inventory::submit! {Registration::new::<LuhnChecksum>("luhn_checksum",2210,Text,Text).with_metadata(info!("analysis","Calculate luhn checksum on input data.",["校验"],"123456789","text"))}
impl Operation for LuhnChecksum {
    fn validate(&self) -> Result<()> {
        if (2..=36).contains(&self.radix) && self.radix.is_multiple_of(2) {
            Ok(())
        } else {
            Err(arg("Expected even radix from 2 through 36"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        luhn_checksum(data, max, self)
    }
}

fn adler32_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in d {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521
    }
    output(format!("{b:04x}{a:04x}"), m)
}
fn fletcher(d: &[u8], m: usize, bits: usize) -> Result<Vec<u8>> {
    let mask = (1u64 << bits) - 1;
    let (mut a, mut b) = (0, 0);
    for word in d.chunks_exact((bits / 8).max(1)) {
        let x = word
            .iter()
            .rev()
            .fold(0u64, |v, &byte| (v << 8) | u64::from(byte));
        a = (a + x) % mask;
        b = (b + a) % mask;
    }
    output(format!("{:0width$x}", (b << bits) | a, width = bits / 2), m)
}
fn fletcher8_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fletcher(&d, m, 4)
}
fn fletcher16_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fletcher(&d, m, 8)
}
fn fletcher32_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fletcher(&d, m, 16)
}
fn fletcher64_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    fletcher(&d, m, 32)
}

#[derive(Serialize, Deserialize, JsonSchema)]
enum Algorithm {
    #[serde(rename = "CRC-32/ISO-HDLC")]
    Iso,
    #[serde(rename = "CRC-32/ISCSI")]
    Iscsi,
    #[serde(rename = "CRC-16/ARC")]
    Arc,
    #[serde(rename = "CRC-16/IBM-3740")]
    Ibm,
    #[serde(rename = "CRC-16/MODBUS")]
    Modbus,
    #[serde(rename = "CRC-8/SMBUS")]
    Smbus,
    #[serde(rename = "CRC-64/ECMA-182")]
    Ecma,
}
fn crc_checksum(d: Vec<u8>, m: usize, a: &CrcChecksum) -> Result<Vec<u8>> {
    use crc::{
        CRC_8_SMBUS, CRC_16_ARC, CRC_16_IBM_3740, CRC_16_MODBUS, CRC_32_ISCSI, CRC_32_ISO_HDLC,
        CRC_64_ECMA_182, Crc,
    };
    let bytes = match a.algorithm {
        Algorithm::Iso => Crc::<u32>::new(&CRC_32_ISO_HDLC)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
        Algorithm::Iscsi => Crc::<u32>::new(&CRC_32_ISCSI)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
        Algorithm::Arc => Crc::<u16>::new(&CRC_16_ARC)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
        Algorithm::Ibm => Crc::<u16>::new(&CRC_16_IBM_3740)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
        Algorithm::Modbus => Crc::<u16>::new(&CRC_16_MODBUS)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
        Algorithm::Smbus => vec![Crc::<u8>::new(&CRC_8_SMBUS).checksum(&d)],
        Algorithm::Ecma => Crc::<u64>::new(&CRC_64_ECMA_182)
            .checksum(&d)
            .to_be_bytes()
            .to_vec(),
    };
    output(hex::encode(bytes), m)
}
fn tcp_ip_checksum(d: Vec<u8>, m: usize) -> Result<Vec<u8>> {
    let mut sum = d
        .chunks(2)
        .map(|p| u64::from(u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)])))
        .sum::<u64>();
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535)
    }
    output(format!("{:04x}", 65535 - sum), m)
}
fn xor_checksum(d: Vec<u8>, m: usize, a: &XorChecksum) -> Result<Vec<u8>> {
    check(m, a.blocksize * 2)?;
    let mut block = vec![0u8; a.blocksize];
    for (i, b) in d.into_iter().enumerate() {
        block[i % a.blocksize] ^= b
    }
    output(hex::encode(block), m)
}
fn luhn_checksum(d: Vec<u8>, m: usize, a: &LuhnChecksum) -> Result<Vec<u8>> {
    let s = utf8(&d)?.trim();
    if s.is_empty() {
        return Ok(vec![]);
    }
    let r = a.radix;
    let (mut sum, mut extra) = (0, 0);
    for (i, ch) in s.chars().rev().enumerate() {
        let v = ch.to_digit(r).ok_or_else(|| bad("Digit outside radix"))?;
        let doubled = 2 * v / r + 2 * v % r;
        let (x, y) = if i % 2 == 0 {
            (v, doubled)
        } else {
            (doubled, v)
        };
        sum = (sum + x) % r;
        extra = (extra + y) % r;
    }
    let digit = char::from_digit((r - extra) % r, r).unwrap();
    let remainder = char::from_digit(sum, r).unwrap();
    output(
        format!("Checksum: {remainder} Checkdigit: {digit} Luhn Validated String: {s}{digit}"),
        m,
    )
}
