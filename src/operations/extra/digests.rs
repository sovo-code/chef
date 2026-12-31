use super::*;
use sha2::Digest;
#[derive(Serialize, Deserialize, JsonSchema)]
enum Sha2Size {
    #[serde(rename = "512")]
    B512,
    #[serde(rename = "384")]
    B384,
    #[serde(rename = "256")]
    B256,
    #[serde(rename = "224")]
    B224,
    #[serde(rename = "512/256")]
    B512_256,
    #[serde(rename = "512/224")]
    B512_224,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum ShaSize {
    #[serde(rename = "512")]
    B512,
    #[serde(rename = "384")]
    B384,
    #[serde(rename = "256")]
    B256,
    #[serde(rename = "224")]
    B224,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Capacity {
    #[serde(rename = "256")]
    C256,
    #[serde(rename = "128")]
    C128,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum RipemdSize {
    #[serde(rename = "320")]
    B320,
    #[serde(rename = "256")]
    B256,
    #[serde(rename = "160")]
    B160,
    #[serde(rename = "128")]
    B128,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum BlakeBSize {
    #[serde(rename = "512")]
    B512,
    #[serde(rename = "384")]
    B384,
    #[serde(rename = "256")]
    B256,
    #[serde(rename = "160")]
    B160,
    #[serde(rename = "128")]
    B128,
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum BlakeSSize {
    #[serde(rename = "256")]
    B256,
    #[serde(rename = "160")]
    B160,
    #[serde(rename = "128")]
    B128,
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Sha2 {
    size: Sha2Size,
    uppercase: bool,
}
impl Default for Sha2 {
    fn default() -> Self {
        Self {
            size: Sha2Size::B512,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Sha2>("sha2",2030,Bytes,Text).with_metadata(info!("hash","Compute the SHA2 digest.",["摘要"],"abc","text"))}
impl Operation for Sha2 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        sha2(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Sha3 {
    size: ShaSize,
    uppercase: bool,
}
impl Default for Sha3 {
    fn default() -> Self {
        Self {
            size: ShaSize::B512,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Sha3>("sha3",2040,Bytes,Text).with_metadata(info!("hash","Compute the SHA3 digest.",["摘要"],"abc","text"))}
impl Operation for Sha3 {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        sha3(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Keccak {
    size: ShaSize,
    uppercase: bool,
}
impl Default for Keccak {
    fn default() -> Self {
        Self {
            size: ShaSize::B512,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Keccak>("keccak",2060,Bytes,Text).with_metadata(info!("hash","Compute the KECCAK digest.",["摘要"],"abc","text"))}
impl Operation for Keccak {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        keccak(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Shake {
    capacity: Capacity,
    #[schemars(range(min=8,max=524280),extend("multipleOf"=8))]
    bits: usize,
    uppercase: bool,
}
impl Default for Shake {
    fn default() -> Self {
        Self {
            capacity: Capacity::C256,
            bits: 512,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Shake>("shake",2070,Bytes,Text).with_metadata(info!("hash","Compute the SHAKE digest.",["摘要"],"abc","text"))}
impl Operation for Shake {
    fn validate(&self) -> Result<()> {
        if self.bits >= 8 && self.bits <= 524280 && self.bits.is_multiple_of(8) {
            Ok(())
        } else {
            Err(arg("Expected 8..524280 bits in whole bytes"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        shake(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Ripemd {
    size: RipemdSize,
    uppercase: bool,
}
impl Default for Ripemd {
    fn default() -> Self {
        Self {
            size: RipemdSize::B320,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Ripemd>("ripemd",2080,Bytes,Text).with_metadata(info!("hash","Compute the RIPEMD digest.",["摘要"],"abc","text"))}
impl Operation for Ripemd {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        ripemd(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Blake2b {
    size: BlakeBSize,
    encoding: Encoding,
    uppercase: bool,
}
impl Default for Blake2b {
    fn default() -> Self {
        Self {
            size: BlakeBSize::B512,
            encoding: Encoding::Hex,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Blake2b>("blake2b",2100,Bytes,Text).with_metadata(info!("hash","Compute the BLAKE2B digest.",["摘要"],"abc","text"))}
impl Operation for Blake2b {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        blake2b(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Blake2s {
    size: BlakeSSize,
    encoding: Encoding,
    uppercase: bool,
}
impl Default for Blake2s {
    fn default() -> Self {
        Self {
            size: BlakeSSize::B256,
            encoding: Encoding::Hex,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Blake2s>("blake2s",2110,Bytes,Text).with_metadata(info!("hash","Compute the BLAKE2S digest.",["摘要"],"abc","text"))}
impl Operation for Blake2s {
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        blake2s(data, max, self)
    }
}
#[derive(Deserialize, Serialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Blake3 {
    #[schemars(range(min = 1, max = 65535))]
    size: usize,
    uppercase: bool,
}
impl Default for Blake3 {
    fn default() -> Self {
        Self {
            size: 16,
            uppercase: false,
        }
    }
}
inventory::submit! {Registration::new::<Blake3>("blake3",2120,Bytes,Text).with_metadata(info!("hash","Compute the BLAKE3 digest.",["摘要"],"abc","text"))}
impl Operation for Blake3 {
    fn validate(&self) -> Result<()> {
        if (1..=65535).contains(&self.size) {
            Ok(())
        } else {
            Err(arg("Expected 1..65535 bytes"))
        }
    }
    fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
        blake3(data, max, self)
    }
}
fn dump(bytes: &[u8], upper: bool, m: usize) -> Result<Vec<u8>> {
    check(m, bytes.len() * 2)?;
    Ok(if upper {
        hex::encode_upper(bytes)
    } else {
        hex::encode(bytes)
    }
    .into_bytes())
}
macro_rules! pick {
 ($op:ident,$params:ident,$size:ident,$($variant:ident=>$hash:ty),+)=>{
 fn $op(d:Vec<u8>,m:usize,a:&$params)->Result<Vec<u8>>{
 match a.size{$($size::$variant=>dump(&<$hash>::digest(&d),a.uppercase,m)),+}
 }
 }
}
pick!(sha2,Sha2,Sha2Size,B512=>sha2::Sha512,B384=>sha2::Sha384,B256=>sha2::Sha256,B224=>sha2::Sha224,B512_256=>sha2::Sha512_256,B512_224=>sha2::Sha512_224);
pick!(sha3,Sha3,ShaSize,B512=>sha3::Sha3_512,B384=>sha3::Sha3_384,B256=>sha3::Sha3_256,B224=>sha3::Sha3_224);
pick!(keccak,Keccak,ShaSize,B512=>sha3::Keccak512,B384=>sha3::Keccak384,B256=>sha3::Keccak256,B224=>sha3::Keccak224);
pick!(ripemd,Ripemd,RipemdSize,B320=>ripemd::Ripemd320,B256=>ripemd::Ripemd256,B160=>ripemd::Ripemd160,B128=>ripemd::Ripemd128);
fn shake(d: Vec<u8>, m: usize, a: &Shake) -> Result<Vec<u8>> {
    use sha3::digest::{ExtendableOutput, Update};
    check(m, a.bits / 4)?;
    let mut bytes = vec![0; a.bits / 8];
    match a.capacity {
        Capacity::C128 => sha3::Shake128::default()
            .chain(&d)
            .finalize_xof_into(&mut bytes),
        Capacity::C256 => sha3::Shake256::default()
            .chain(&d)
            .finalize_xof_into(&mut bytes),
    }
    dump(&bytes, a.uppercase, m)
}
fn blake3(d: Vec<u8>, m: usize, a: &Blake3) -> Result<Vec<u8>> {
    check(m, a.size * 2)?;
    let mut bytes = vec![0; a.size];
    blake3::Hasher::new()
        .update(&d)
        .finalize_xof()
        .fill(&mut bytes);
    dump(&bytes, a.uppercase, m)
}
#[derive(Serialize, Deserialize, JsonSchema)]
enum Encoding {
    Hex,
    Base64,
}
macro_rules! blake {
 ($op:ident,$params:ident,$size:ident,$hash:ty,$($variant:ident=>$n:literal),+)=>{
 fn $op(d:Vec<u8>,m:usize,a:&$params)->Result<Vec<u8>>{
 use blake2::digest::{VariableOutput,Update};
 let n=match a.size{$($size::$variant=>$n),+};
 let mut state=<$hash>::new(n).map_err(arg)?;
 state.update(&d);let mut bytes=vec![0;n];
 state.finalize_variable(&mut bytes).map_err(bad)?;
 match a.encoding{Encoding::Hex=>dump(&bytes,a.uppercase,m),Encoding::Base64=>output(STANDARD.encode(bytes),m)}
 }
 }
}
blake!(blake2b,Blake2b,BlakeBSize,blake2::Blake2bVar,B512=>64,B384=>48,B256=>32,B160=>20,B128=>16);
blake!(blake2s,Blake2s,BlakeSSize,blake2::Blake2sVar,B256=>32,B160=>20,B128=>16);
