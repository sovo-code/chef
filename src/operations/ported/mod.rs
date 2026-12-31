mod add_text_to_image;
mod aes_decrypt;
mod aes_encrypt;
mod aes_key_unwrap;
mod aes_key_wrap;
mod affine_cipher_decode;
mod affine_cipher_encode;
mod amf_decode;
mod amf_encode;
mod analyse_hash;
mod argon2;
mod argon2_compare;
mod avro_to_json;
mod bacon_cipher_decode;
mod bacon_cipher_encode;
mod bcrypt;
mod bcrypt_compare;
mod bcrypt_parse;
mod bifid_cipher_decode;
mod bifid_cipher_encode;
mod blowfish_decrypt;
mod blowfish_encrypt;
mod bson_deserialise;
mod bson_serialise;
mod caesar_box_cipher;
mod caret_m_decode;
mod cetacean_cipher_decode;
mod cetacean_cipher_encode;
mod chacha;
mod ciphersaber2_decrypt;
mod ciphersaber2_encrypt;
mod cmac;
mod compare_ctph_hashes;
mod compare_ssdeep_hashes;
mod convert_coordinate_format;
mod css_beautify;
mod css_minify;
mod ctph;
mod derive_evp_key;
mod derive_hkdf_key;
mod derive_pbkdf2_key;
mod des_decrypt;
mod des_encrypt;
mod diff;
mod disassemble_arm;
mod disassemble_x86;
mod dns_over_https;
mod ecdsa_sign;
mod ecdsa_signature_conversion;
mod ecdsa_verify;
mod elf_info;
mod enigma;
mod extract_audio_metadata;
mod extract_exif;
mod extract_files;
mod extract_id3;
mod extract_lsb;
mod fernet_decrypt;
mod fernet_encrypt;
mod file_tree;
mod flask_session_decode;
mod flask_session_sign;
mod flask_session_verify;
mod from_bech32;
mod fuzzy_match;
mod generate_all_checksums;
mod generate_all_hashes;
mod generate_de_bruijn_sequence;
mod generate_ecdsa_key_pair;
mod generate_hotp;
mod generate_lorem_ipsum;
mod generate_pgp_key_pair;
mod generate_qr_code;
mod generate_rsa_key_pair;
mod generate_totp;
mod generate_uuid;
mod generic_code_beautify;
mod get_time;
mod gost_decrypt;
mod gost_encrypt;
mod gost_hash;
mod gost_key_unwrap;
mod gost_key_wrap;
mod gost_mac;
mod gost_sign;
mod gost_verify;
mod has_160;
mod hassh_client_fingerprint;
mod hassh_server_fingerprint;
mod heatmap_chart;
mod hex_density_chart;
mod hmac;
mod http_request;
mod index_of_coincidence;
mod ipv6_transition_addresses;
mod ja3_fingerprint;
mod ja3s_fingerprint;
mod ja4_fingerprint;
mod ja4server_fingerprint;
mod javascript_beautify;
mod javascript_minify;
mod javascript_parser;
mod jpath_expression;
mod jq;
mod jsonata_query;
mod jwk_to_pem;
mod jwt_decode;
mod jwt_sign;
mod jwt_verify;
mod lorenz;
mod ls47_decrypt;
mod ls47_encrypt;
mod lznt1_decompress;
mod lzstring_compress;
mod lzstring_decompress;
mod md6;
mod microsoft_script_decoder;
mod mime_decoding;
mod numberwang;
mod offset_checker;
mod optical_character_recognition;
mod p_list_viewer;
mod parity_bit;
mod parse_asn1_hex_string;
mod parse_csr;
mod parse_ip_range;
mod parse_qr_code;
mod parse_ssh_host_key;
mod parse_user_agent;
mod parse_x509_certificate;
mod parse_x509_crl;
mod pem_to_jwk;
mod pgp;
mod pgp_decrypt;
mod pgp_decrypt_and_verify;
mod pgp_encrypt;
mod pgp_encrypt_and_sign;
mod pgp_verify;
mod php_deserialize;
mod php_serialize;
mod play_media;
mod protobuf_decode;
mod protobuf_encode;
mod protobuf_schema;
mod pseudo_random_integer_generator;
mod pseudo_random_number_generator;
mod public_key_from_certificate;
mod public_key_from_private_key;
mod rabbit;
mod rail_fence_cipher_decode;
mod rail_fence_cipher_encode;
mod rake;
mod randomize_colour_palette;
mod rc2_decrypt;
mod rc2_encrypt;
mod rc4;
mod rc4_drop;
mod rc6_decrypt;
mod rc6_encrypt;
mod remove_exif;
mod rison_decode;
mod rison_encode;
mod rot8000;
mod rsa_backend;
mod rsa_decrypt;
mod rsa_encrypt;
mod rsa_sign;
mod rsa_verify;
mod salsa20;
mod scatter_chart;
mod scrypt;
mod series_chart;
mod sha0;
mod show_base64_offsets;
mod show_on_map;
mod shuffle;
mod sigaba;
mod sleep;
mod sm2_decrypt;
mod sm2_encrypt;
mod sm4_decrypt;
mod sm4_encrypt;
mod snefru;
mod split_colour_channels;
mod sql_beautify;
mod sql_minify;
mod ssdeep;
mod streebog;
mod syntax_highlighter;
mod template;
mod text_integer_conversion;
mod to_bech32;
mod to_table;
mod triple_des_decrypt;
mod triple_des_encrypt;
mod typex;
mod xkcd_random_number;
mod xpath_expression;
mod xsalsa20;
mod xxtea_decrypt;
mod xxtea_encrypt;
mod yara_rules;

// The modules contain only the ported data transformations and native chef
// settings. Named and recipe arguments are compiled by the same registry.
use super::{Bytes, Text, check, error, limit};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
struct Param(Value);
impl Param {
    fn as_bool(&self) -> Option<bool> {
        self.0.as_bool()
    }
    fn as_str(&self) -> Option<&str> {
        self.0.as_str()
    }
    fn as_f64(&self) -> Option<f64> {
        self.0.as_f64()
    }
    fn as_i64(&self) -> Option<i64> {
        self.0.as_i64()
    }
    fn as_usize(&self) -> Option<usize> {
        self.0.as_u64()?.try_into().ok()
    }
}
#[derive(Debug)]
enum Failure {
    InvalidArgument { name: String, reason: String },
    InvalidInput(String),
    ProcessingError(String),
}
fn invalid(msg: impl ToString) -> Value {
    error("INVALID_ARGUMENT", msg)
}
fn key_bytes(input: &Param) -> Result<Vec<u8>, Failure> {
    let text = input.as_str().unwrap_or_default();
    let fail = || Failure::InvalidArgument {
        name: "key".into(),
        reason: "Bad key encoding".into(),
    };
    if let Some(raw) = text
        .strip_prefix("hex:")
        .or_else(|| text.strip_prefix("0x"))
    {
        hex::decode(raw).map_err(|_| fail())
    } else if let Some(raw) = text.strip_prefix("base64:") {
        STANDARD.decode(raw).map_err(|_| fail())
    } else {
        Ok(text.as_bytes().to_vec())
    }
}
fn apply(
    name: &str,
    params: &impl serde::Serialize,
    data: Vec<u8>,
    max: usize,
    transform: impl FnOnce(Vec<u8>, &[Param]) -> Result<Vec<u8>, Failure>,
) -> crate::engine::Result<Vec<u8>> {
    let Value::Object(values) = serde_json::to_value(params).map_err(invalid)? else {
        return Err(invalid("Invalid settings"));
    };
    let params: Vec<_> = values.into_values().map(Param).collect();
    let cap = match name {
        "argon2_compare" | "bcrypt_compare" => 4096,
        "jsonata_query"
        | "yara_rules"
        | "flask_session_decode"
        | "flask_session_sign"
        | "flask_session_verify" => 1048576,
        "lorenz" | "sigaba" | "jwk_to_pem" | "pem_to_jwk" => 262144,
        "sm2_encrypt"
        | "sm2_decrypt"
        | "ecdsa_verify"
        | "public_key_from_private_key"
        | "gost_key_wrap"
        | "gost_key_unwrap" => 65536,
        "jwt_sign" | "jwt_verify" | "fernet_encrypt" | "fernet_decrypt" => 1048576,
        "javascript_parser" => 4096,
        "avro_to_json" | "public_key_from_certificate" => 262144,
        "rc6_encrypt" | "rc6_decrypt" | "ls47_encrypt" | "ls47_decrypt" | "enigma" | "typex"
        | "numberwang" | "shuffle" => 16384,
        "generate_hotp" | "generate_totp" | "derive_hkdf_key" | "bcrypt" | "argon2" | "scrypt" => {
            4096
        }
        "show_base64_offsets"
        | "parse_asn1_hex_string"
        | "protobuf_decode"
        | "protobuf_encode"
        | "extract_files"
        | "ctph"
        | "p_list_viewer"
        | "amf_encode" => 262144,
        "file_tree"
        | "offset_checker"
        | "to_table"
        | "parse_user_agent"
        | "compare_ctph_hashes"
        | "compare_ssdeep_hashes"
        | "fuzzy_match" => 4096,
        "rail_fence_cipher_encode"
        | "diff"
        | "rake"
        | "php_deserialize"
        | "rison_decode"
        | "xpath_expression"
        | "text_integer_conversion"
        | "generic_code_beautify"
        | "css_beautify"
        | "javascript_beautify"
        | "sql_beautify"
        | "template"
        | "rail_fence_cipher_decode"
        | "bifid_cipher_encode"
        | "bifid_cipher_decode"
        | "lzstring_compress" => 32768,
        "parse_ssh_host_key" | "parse_ip_range" | "convert_coordinate_format" => 4096,
        "cetacean_cipher_encode"
        | "bacon_cipher_encode"
        | "heatmap_chart"
        | "hex_density_chart"
        | "series_chart"
        | "scatter_chart"
        | "lzstring_decompress"
        | "lznt1_decompress"
        | "amf_decode"
        | "bson_deserialise" => 262144,
        _ => 16 * 1024 * 1024,
    };
    if data.len() > cap {
        return Err(limit("input", cap));
    }
    for param in &params {
        if let Some(s) = param.as_str()
            && s.len() > 65536
        {
            return Err(invalid("Parameter too large"));
        }
    }
    if matches!(
        name,
        "parse_qr_code"
            | "optical_character_recognition"
            | "extract_lsb"
            | "add_text_to_image"
            | "randomize_colour_palette"
            | "split_colour_channels"
    ) {
        let (w, h) = image::ImageReader::new(std::io::Cursor::new(&data))
            .with_guessed_format()
            .map_err(|e| error("INVALID_INPUT", e))?
            .into_dimensions()
            .map_err(|e| error("INVALID_INPUT", e))?;
        if w > 4096 || h > 4096 || w * h > 4_194_304 {
            return Err(limit("image pixels", 4_194_304));
        }
    }
    if matches!(
        name,
        "css_beautify" | "sql_beautify" | "javascript_beautify" | "generic_code_beautify"
    ) {
        if params
            .first()
            .and_then(Param::as_str)
            .is_some_and(|s| s.len() > 32)
        {
            return Err(invalid("Indent exceeds 32 bytes"));
        }
        if data
            .iter()
            .filter(|c| matches!(**c, b'{' | b'(' | b'['))
            .count()
            > 128
        {
            return Err(limit("nesting", 128));
        }
    }
    if name == "template"
        && params
            .first()
            .and_then(Param::as_str)
            .is_some_and(|s| s.matches("{{").count() > 256)
    {
        return Err(limit("template substitutions", 256));
    }
    if matches!(
        name,
        "aes_encrypt"
            | "aes_decrypt"
            | "aes_key_wrap"
            | "aes_key_unwrap"
            | "chacha"
            | "salsa20"
            | "xsalsa20"
            | "rabbit"
            | "rc4"
            | "rc4_drop"
            | "rc6_encrypt"
            | "rc6_decrypt"
            | "rc2_encrypt"
            | "rc2_decrypt"
            | "xxtea_encrypt"
            | "xxtea_decrypt"
            | "ls47_encrypt"
            | "ls47_decrypt"
            | "argon2"
            | "scrypt"
    ) && params
        .first()
        .and_then(Param::as_str)
        .is_none_or(str::is_empty)
    {
        return Err(invalid("Provide a key or salt"));
    }
    if matches!(name, "generate_hotp" | "generate_totp") && data.is_empty() {
        return Err(invalid("Provide a Base32 secret"));
    }
    if name == "javascript_parser"
        && data
            .iter()
            .filter(|c| matches!(**c, b'{' | b'(' | b'[' | b'!' | b'+' | b'-' | b'=' | b'?'))
            .count()
            > 96
    {
        return Err(limit("syntax depth", 96));
    }
    let output = transform(data, &params).map_err(|e| match e {
        Failure::InvalidArgument { name, reason } => invalid(format!("{name}: {reason}")),
        Failure::InvalidInput(msg) | Failure::ProcessingError(msg) => error("INVALID_INPUT", msg),
    })?;
    check(max, output.len())?;
    Ok(output)
}

fn local(name: &str, data: Vec<u8>) -> Result<Vec<u8>, Failure> {
    use crate::registry::{Arguments, lookup};
    let fail = |e: Value| {
        Failure::InvalidInput(
            e["message"]
                .as_str()
                .unwrap_or("Conversion failed")
                .to_owned(),
        )
    };
    let op = lookup(name).map_err(fail)?;
    let step = (op.compile)(Arguments::Named("{}")).map_err(fail)?;
    step.apply(data, crate::engine::DEFAULT_BYTES).map_err(fail)
}
