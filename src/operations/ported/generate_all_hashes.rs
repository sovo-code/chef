// Extracted and modified for chef. Source revision and license in THIRD_PARTY.md.
/*
 * -----------------------------------------------------------------------------
 * Project:     rxchef
 * Author:      Michael Weiss
 * Source:      Ported from GCHQ's CyberChef (JavaScript)
 * License:     Apache-2.0
 * Description: Implementation of the Generate all hashes operation.
 * -----------------------------------------------------------------------------
 */

use blake2::{Blake2b512, Blake2s256};

use fuzzyhash::FuzzyHash;
use md2::Md2;
use md4::Md4;
use md5::Md5;
use ripemd::{Ripemd128, Ripemd160, Ripemd256, Ripemd320};
use sha1::Sha1;
// Use sha2's re-export of digest 0.10
use sha2::digest::{
    Digest as Digest10, ExtendableOutput as ExtendableOutput10, Update as Update10,
    XofReader as XofReader10,
};
use sha2::{Sha224, Sha256, Sha384, Sha512};
use sha3::{
    Keccak224, Keccak256, Keccak384, Keccak512, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128,
    Shake256,
};
use streebog::{Streebog256, Streebog512};
use whirlpool::Whirlpool;

use super::{Failure, Param};

/// Generate all hashes operation
struct GenerateAllHashes;

impl GenerateAllHashes {
    fn transform(&self, input: Vec<u8>, args: &[Param]) -> Result<Vec<u8>, Failure> {
        let length_filter = args.first().and_then(|v| v.as_str()).unwrap_or("All");
        let include_names = args.get(1).and_then(|v| v.as_bool()).unwrap_or(true);

        let hashes = [
            // Use the local digest 0.10 implementations.
            ("MD2", run_hash10::<Md2>(&input)),
            ("MD4", run_hash10::<Md4>(&input)),
            ("Whirlpool", run_hash10::<Whirlpool>(&input)),
            ("Streebog-256", run_hash10::<Streebog256>(&input)),
            ("Streebog-512", run_hash10::<Streebog512>(&input)),
            // Digest 0.10 hashes
            ("MD5", run_hash10::<Md5>(&input)),
            // SHA-0 is not SHA-1: the two differ by a single rotate in the message
            // schedule. Substituting SHA-1 here labelled a SHA-1 digest as SHA-0,
            // so this listing reported a cryptographic value that was simply
            // wrong. The dedicated `SHA0` operation implements the real algorithm.
            ("SHA0", super::sha0::sha0_hex(&input, 80)),
            ("SHA1", run_hash10::<Sha1>(&input)),
            ("SHA2 224", run_hash10::<Sha224>(&input)),
            ("SHA2 256", run_hash10::<Sha256>(&input)),
            ("SHA2 384", run_hash10::<Sha384>(&input)),
            ("SHA2 512", run_hash10::<Sha512>(&input)),
            ("SHA3 224", run_hash10::<Sha3_224>(&input)),
            ("SHA3 256", run_hash10::<Sha3_256>(&input)),
            ("SHA3 384", run_hash10::<Sha3_384>(&input)),
            ("SHA3 512", run_hash10::<Sha3_512>(&input)),
            ("Keccak 224", run_hash10::<Keccak224>(&input)),
            ("Keccak 256", run_hash10::<Keccak256>(&input)),
            ("Keccak 384", run_hash10::<Keccak384>(&input)),
            ("Keccak 512", run_hash10::<Keccak512>(&input)),
            ("Shake 128", run_xof10::<Shake128>(&input, 32)), // 256 bits
            ("Shake 256", run_xof10::<Shake256>(&input, 64)), // 512 bits
            ("RIPEMD-128", run_hash10::<Ripemd128>(&input)),
            ("RIPEMD-160", run_hash10::<Ripemd160>(&input)),
            ("RIPEMD-256", run_hash10::<Ripemd256>(&input)),
            ("RIPEMD-320", run_hash10::<Ripemd320>(&input)),
            ("BLAKE2b-512", run_hash10::<Blake2b512>(&input)),
            ("BLAKE2s-256", run_hash10::<Blake2s256>(&input)),
            ("SSDEEP", FuzzyHash::new(&input).to_string()),
        ];
        let mut output = String::new();
        for (name, digest) in hashes {
            if length_filter != "All" {
                let bits = (digest.len() * 4).to_string();
                if name == "SSDEEP" || bits != length_filter {
                    continue;
                }
            }

            if include_names {
                let padding = if name.len() < 13 {
                    " ".repeat(13 - name.len())
                } else {
                    "".to_string()
                };
                output.push_str(&format!("{}:{}{}\n", name, padding, digest));
            } else {
                output.push_str(&format!("{}\n", digest));
            }
        }

        Ok(output.into_bytes())
    }
}

fn run_hash10<D: Digest10>(input: &[u8]) -> String {
    let mut hasher = D::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn run_xof10<D>(input: &[u8], output_len: usize) -> String
where
    D: Update10 + ExtendableOutput10 + Default,
{
    let mut hasher = D::default();
    hasher.update(input);
    let mut reader = hasher.finalize_xof();
    let mut res = vec![0u8; output_len];
    reader.read(&mut res);
    hex::encode(res)
}
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
enum LengthBitsChoice {
    #[serde(rename = "All")]
    V0,
    #[serde(rename = "128")]
    V1,
    #[serde(rename = "160")]
    V2,
    #[serde(rename = "224")]
    V3,
    #[serde(rename = "256")]
    V4,
    #[serde(rename = "320")]
    V5,
    #[serde(rename = "384")]
    V6,
    #[serde(rename = "512")]
    V7,
}
#[derive(serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
struct Params {
    length_bits: LengthBitsChoice,
    include_names: bool,
}
impl Default for Params {
    fn default() -> Self {
        Self {
            length_bits: LengthBitsChoice::V0,
            include_names: true,
        }
    }
}
impl crate::registry::Operation for Params {
    fn apply(&self, data: Vec<u8>, max: usize) -> crate::engine::Result<Vec<u8>> {
        super::apply("generate_all_hashes", self, data, max, |input, args| {
            GenerateAllHashes.transform(input, args)
        })
    }
}
inventory::submit! {crate::registry::Registration::new::<Params>("generate_all_hashes",4690,super::Bytes,super::Text).with_metadata(info!("hash","Compute a list of digests, optionally filtered by bit length.",["摘要"],"HELLO","text"))}
