use super::*;

#[derive(Default, Deserialize, Serialize, JsonSchema, Clone, Copy)]
enum Format {
    #[default]
    #[serde(rename = "Single integer")]
    Single,
    #[serde(rename = "FIDO")]
    Fido,
}
const MAX_SINGLE: usize = 4096;
fn width(n: usize) -> usize {
    (n as f64 * 8. * std::f64::consts::LOG10_2).ceil() as usize
}
#[derive(Default, Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct ToBase10 {
    format: Format,
}
inventory::submit! {Registration::new::<ToBase10>("to_base10",1220,Bytes,Text).with_metadata(info!("encoding","Write padded little-endian decimal digits.",["十进制"],"abc","text"))}
impl Operation for ToBase10 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        let chunk = match self.format {
            Format::Fido => 7,
            Format::Single => {
                if data.len() > MAX_SINGLE {
                    return Err(limit("Base10 bytes", MAX_SINGLE));
                }
                MAX_SINGLE
            }
        };
        let mut b = Buffer::new(max);
        for part in data.chunks(chunk) {
            let mut digits = vec![0u8; width(part.len())];
            for &byte in part.iter().rev() {
                let mut carry = u16::from(byte);
                for d in digits.iter_mut().rev() {
                    carry += u16::from(*d) * 256;
                    *d = (carry % 10) as u8;
                    carry /= 10
                }
            }
            for digit in &mut digits {
                *digit += b'0'
            }
            b.push(&digits)?
        }
        Ok(b.bytes)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct FromBase10 {
    format: Format,
    remove_non_alphabet: bool,
}
impl Default for FromBase10 {
    fn default() -> Self {
        Self {
            format: Format::Single,
            remove_non_alphabet: true,
        }
    }
}
inventory::submit! {Registration::new::<FromBase10>("from_base10",1230,Text,Bytes).with_metadata(info!("encoding","Read padded little-endian decimal digits.",["十进制"],"06513249","text"))}
impl Operation for FromBase10 {
    fn apply(&self, mut data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        if self.remove_non_alphabet {
            data.retain(u8::is_ascii_digit)
        } else if !data.iter().all(u8::is_ascii_digit) {
            return Err(bad("Invalid decimal digit"));
        }
        let chunk = match self.format {
            Format::Fido => 17,
            Format::Single => {
                if data.len() > width(MAX_SINGLE) {
                    return Err(limit("Base10 digits", width(MAX_SINGLE)));
                }
                width(MAX_SINGLE)
            }
        };
        let mut b = Buffer::new(max);
        for part in data.chunks(chunk) {
            let len = (part.len() as f64 / (8. * std::f64::consts::LOG10_2)) as usize;
            if width(len) != part.len() {
                return Err(bad("Invalid decimal block length"));
            }
            let mut bytes = vec![0u8; len];
            for &digit in part {
                let mut carry = u16::from(digit - b'0');
                for byte in &mut bytes {
                    carry += u16::from(*byte) * 10;
                    *byte = carry as u8;
                    carry >>= 8
                }
                if carry != 0 {
                    return Err(bad("Decimal block overflow"));
                }
            }
            b.push(&bytes)?
        }
        Ok(b.bytes)
    }
}
