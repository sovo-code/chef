use super::*;
use sha2::Digest;
macro_rules! hash_op {
    ($ty:ident,$name:literal,$meta:expr,$order:literal,$algo:ty) => {
        #[derive(Default, Deserialize, Serialize, JsonSchema)]
        #[serde(default, deny_unknown_fields)]
        struct $ty {
            /// Emit uppercase hexadecimal digits.
            uppercase: bool,
        }
        inventory::submit! {Registration::new::<$ty>($name,$order,Bytes,Text).with_metadata($meta)}
        impl Operation for $ty {
            fn apply(&self, data: Vec<u8>, max: usize) -> Result<Vec<u8>> {
                check(max, <$algo as Digest>::output_size() * 2)?;
                let digest = <$algo>::digest(&data);
                let text = if self.uppercase {
                    hex::encode_upper(digest)
                } else {
                    hex::encode(digest)
                };
                Ok(text.into_bytes())
            }
        }
    };
}
hash_op!(
    Sha256,
    "sha256",
    info!(
        "hash",
        "Compute the SHA-256 digest as hexadecimal text.",
        ["digest", "checksum", "摘要", "哈希"],
        "abc",
        "text"
    ),
    150,
    sha2::Sha256
);
hash_op!(
    Sha384,
    "sha384",
    info!(
        "hash",
        "Compute the SHA-384 digest as hexadecimal text.",
        ["digest", "checksum", "摘要", "哈希"],
        "abc",
        "text"
    ),
    160,
    sha2::Sha384
);
hash_op!(
    Sha512,
    "sha512",
    info!(
        "hash",
        "Compute the SHA-512 digest as hexadecimal text.",
        ["digest", "checksum", "摘要", "哈希"],
        "abc",
        "text"
    ),
    170,
    sha2::Sha512
);
hash_op!(
    Sha3_256,
    "sha3_256",
    info!(
        "hash",
        "Compute the SHA3-256 digest as hexadecimal text.",
        ["digest", "checksum", "摘要", "哈希"],
        "abc",
        "text"
    ),
    180,
    sha3::Sha3_256
);
hash_op!(
    Md2Op,
    "md2",
    info!(
        "hash",
        "Compute the MD2 digest for legacy file interoperability.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    1990,
    md2::Md2
);
hash_op!(
    Md4Op,
    "md4",
    info!(
        "hash",
        "Compute the MD4 digest for legacy file interoperability.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    2000,
    md4::Md4
);
hash_op!(
    Md5Op,
    "md5",
    info!(
        "hash",
        "Compute the MD5 digest for legacy file interoperability.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    2010,
    md5::Md5
);
hash_op!(
    Sha1Op,
    "sha1",
    info!(
        "hash",
        "Compute the SHA1 digest for legacy file interoperability.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    2020,
    sha1::Sha1
);
hash_op!(
    Sm3Op,
    "sm3",
    info!(
        "hash",
        "Compute the SM3 digest.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    2050,
    sm3::Sm3
);
hash_op!(
    WhirlpoolOp,
    "whirlpool",
    info!(
        "hash",
        "Compute the WHIRLPOOL digest.",
        ["digest", "摘要", "哈希"],
        "abc",
        "text"
    ),
    2090,
    whirlpool::Whirlpool
);
