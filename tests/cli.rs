use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

fn invoke(args: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_chef"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(data);
    child.wait_with_output().unwrap()
}
fn ok(args: &[&str], data: &[u8]) -> Vec<u8> {
    let out = invoke(args, data);
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    out.stdout
}
fn agent(args: &[&str], input: &[u8], success: bool) -> Value {
    let out = invoke(args, input);
    assert_eq!(out.status.success(), success, "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    let value: Value = serde_json::from_slice(&out.stdout).expect("single JSON response");
    assert_eq!(value["ok"], success);
    value
}
#[test]
fn human_commands() {
    assert_eq!(ok(&["base64", "encode", "Hello"], b""), b"SGVsbG8=");
    assert_eq!(ok(&["base64", "decode", "SGVsbG8="], b""), b"Hello");
    assert_eq!(ok(&["hex", "encode", "你好"], b""), b"e4 bd a0 e5 a5 bd");
}
#[test]
fn help_explains_pipes() {
    assert!(
        String::from_utf8(ok(&["--help"], b""))
            .unwrap()
            .contains("pipe")
    );
}
#[test]
fn binary_round_trip() {
    let input: Vec<_> = (0..=255).collect();
    for codec in ["base64", "hex"] {
        let encoded = ok(&[codec, "encode"], &input);
        assert!(!encoded.is_empty());
        assert_eq!(ok(&[codec, "decode"], &encoded), input);
    }
}
#[test]
fn pipeline() {
    assert_eq!(
        ok(&["pipe", "from_base64 | to_hex"], b"SGVsbG8=\r\n"),
        b"48 65 6c 6c 6f"
    );
}
#[test]
fn discovery() {
    let v = agent(&["search", "BASE64", "--json"], b"", true);
    assert_eq!(
        v["operations"],
        json!([
            "to_base64",
            "from_base64",
            "parse_ssh_host_key",
            "show_base64_offsets"
        ])
    );
    let desc = agent(&["describe", "to_hex", "--json"], b"", true);
    assert_eq!(desc["args"]["delimiter"]["default"], "Space");
    assert_eq!(desc["output"], "string");
}
#[test]
fn machine_binary() {
    let v = agent(&["run", "from_base64", "--json"], b"AP8=", true);
    assert_eq!(
        v["output"],
        json!({"type":"bytes","encoding":"base64","data":"AP8="})
    );
    assert_eq!(v["meta"]["output_bytes"], 2);
}
#[test]
fn recipe_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = |s: &str| dir.path().join(s).to_str().unwrap().to_owned();
    let (r, i, o) = (path("recipe.json"), path("in.bin"), path("out.bin"));
    fs::write(
        &r,
        br#"[{"op":"From Base64","args":[]},{"op":"To Hex","args":["Colon"]}]"#,
    )
    .unwrap();
    fs::write(&i, "SGVsbG8=").unwrap();
    let v = agent(&["bake", &r, "-i", &i, "-o", &o, "--json"], b"", true);
    assert_eq!(fs::read(&o).unwrap(), b"48:65:6c:6c:6f");
    assert_eq!(v["meta"]["steps"], 2);
    assert!(v["output"].get("data").is_none());
}
#[test]
fn structured_failure() {
    let v = agent(&["pipe", "to_hex | missing", "--json"], b"abc", false);
    assert_eq!(v["error"]["code"], "UNKNOWN_OPERATION");
    assert_eq!(v["error"]["step"], 1);
    assert_eq!(v["error"]["operation"], "missing");
}
#[test]
fn bad_input_no_partial_output() {
    let out = invoke(&["base64", "decode", "!!"], b"");
    assert!(!out.status.success() && out.stdout.is_empty() && !out.stderr.is_empty());
}
#[test]
fn invalid_recipe_preserves_output() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(br#"[{"op":"To Hex","args":["bogus"]}]"#)
        .unwrap();
    let path = file.path().to_str().unwrap();
    let before = fs::read(path).unwrap();
    let v = agent(&["bake", path, "-o", path, "--json"], b"abc", false);
    assert_eq!(v["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(fs::read(path).unwrap(), before);
}
#[test]
fn json_usage_error() {
    assert_eq!(
        agent(&["run", "--json"], b"", false)["error"]["code"],
        "USAGE"
    );
}

fn recipe_call(recipe: &str, data: &[u8], success: bool, validate: bool) -> Value {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(recipe.as_bytes()).unwrap();
    agent(
        &[
            if validate { "validate" } else { "bake" },
            file.path().to_str().unwrap(),
            "--json",
        ],
        data,
        success,
    )
}

#[test]
fn reject_bad_recipe_shapes() {
    for raw in [
        "null",
        "{}",
        "[]",
        "[1]",
        r#"[{"op":1}]"#,
        r#"[{"op":"To Hex","args":{}}]"#,
        r#"[{"op":"To Hex","extra":1}]"#,
    ] {
        assert_eq!(
            recipe_call(raw, b"", false, false)["error"]["code"],
            "INVALID_ARGUMENT"
        );
    }
    assert_eq!(
        recipe_call("[", b"", false, false)["error"]["code"],
        "INVALID_RECIPE"
    );
}
#[test]
fn validate_without_decoding() {
    let result = recipe_call(
        r#"[{"op":"From Hex","args":["Auto"]},{"op":"To Hex","args":["Space",0]}]"#,
        b"not hex",
        true,
        true,
    );
    assert_eq!(result["steps"], 2);
}
#[test]
fn reject_bad_parameters() {
    for args in [
        json!([1]),
        json!(["bad"]),
        json!(["None", -1]),
        json!(["Space", 1.2]),
        json!(["Colon", 0, 1]),
    ] {
        let raw = json!([{"op":"To Hex","args":args}]).to_string();
        let e = &recipe_call(&raw, b"", false, true)["error"];
        assert_eq!(e["code"], "INVALID_ARGUMENT");
        assert_eq!(e["step"], 0);
        assert_eq!(e["operation"], "to_hex");
    }
}
#[test]
fn preflight_before_input() {
    let e = &agent(
        &[
            "pipe",
            "from_hex | missing",
            "-i",
            "nonexistent-file-xyz",
            "--json",
        ],
        b"",
        false,
    )["error"];
    assert_eq!(e["code"], "UNKNOWN_OPERATION");
    assert_eq!(e["step"], 1);
}
#[test]
fn empty_segments_fail() {
    for (pipe, i) in [
        ("", 0),
        ("|to_hex", 0),
        ("to_hex | | from_hex", 1),
        ("to_hex|", 1),
    ] {
        let e = &agent(&["pipe", pipe, "--json"], b"", false)["error"];
        assert_eq!(e["step"], i);
        assert_eq!(e["code"], "INVALID_ARGUMENT");
    }
}
#[test]
fn hex_export_with_wrapping() {
    let v = recipe_call(
        r#"[{"op":"From Hex","args":["Auto"]},{"op":"To Hex","args":["Colon",2]}]"#,
        b"00 01 fe ff",
        true,
        false,
    );
    assert_eq!(v["output"]["data"], "00:01\nfe:ff");
}
#[test]
fn base64_export() {
    let v = recipe_call(
        r#"[{"op":"From Base64","args":["A-Za-z0-9+/=",true,false]},{"op":"To Base64","args":["A-Za-z0-9+/="]}]"#,
        b"S!Gk=",
        true,
        false,
    );
    assert_eq!(v["output"]["data"], "SGk=");
}
#[test]
fn utf8_text_is_explicit() {
    let v = agent(
        &["pipe", "from_hex | utf8_decode", "--json"],
        b"e4 bd a0 00",
        true,
    );
    assert_eq!(v["output"], json!({"type":"string","data":"你\0"}));
    assert_eq!(v["meta"]["output_bytes"], 4);
    assert_eq!(
        ok(&["pipe", "utf8_decode | utf8_encode"], "你好".as_bytes()),
        "你好".as_bytes()
    );
}
#[test]
fn malformed_bytes_never_replaced() {
    for (op, data) in [
        ("from_hex", "abc"),
        ("from_hex", "g0"),
        ("from_base64", "AB=="),
        ("from_base64", "A"),
        ("from_hex | utf8_decode", "ff"),
    ] {
        let e = &agent(&["pipe", op, "--json"], data.as_bytes(), false)["error"];
        assert_eq!(e["code"], "INVALID_INPUT");
        assert_eq!(e["step"], op.matches('|').count());
    }
}
#[test]
fn empty_input_is_valid() {
    for op in [
        "to_hex",
        "from_hex",
        "to_base64",
        "from_base64",
        "utf8_decode",
        "utf8_encode",
    ] {
        assert_eq!(ok(&["run", op], b""), b"");
    }
}
#[test]
fn limits_apply_to_intermediates() {
    let e = &agent(
        &["pipe", "to_hex | from_hex", "--max-output", "4", "--json"],
        b"ab",
        false,
    )["error"];
    assert_eq!(e["code"], "LIMIT_EXCEEDED");
    assert_eq!(e["step"], 0);
    assert_eq!(
        ok(&["pipe", "to_hex | from_hex", "--max-output", "5"], b"ab"),
        b"ab"
    );
}
#[test]
fn exact_output_limits() {
    for (op, data, len) in [
        ("from_base64", "YQ==", 1),
        ("to_base64", "abc", 4),
        ("from_hex", "00 ff", 2),
        ("to_hex", "abc", 8),
        ("utf8_decode", "你", 3),
    ] {
        assert_eq!(
            ok(&["run", op, data, "--max-output", &len.to_string()], b"").len(),
            len
        );
        assert_eq!(
            agent(
                &[
                    "run",
                    op,
                    data,
                    "--max-output",
                    &(len - 1).to_string(),
                    "--json"
                ],
                b"",
                false
            )["error"]["code"],
            "LIMIT_EXCEEDED"
        );
    }
}
#[test]
fn input_limits_all_sources() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(b"abc").unwrap();
    for extra in [
        vec![],
        vec!["abc"],
        vec!["-i", file.path().to_str().unwrap()],
    ] {
        let mut args = vec!["run", "to_hex", "--max-input", "2", "--json"];
        args.extend(extra);
        assert_eq!(
            agent(&args, b"abc", false)["error"]["code"],
            "LIMIT_EXCEEDED"
        );
    }
    assert_eq!(
        ok(&["run", "to_hex", "--max-input", "3"], b"abc"),
        b"61 62 63"
    );
}
#[test]
fn step_limit() {
    assert_eq!(
        agent(
            &["pipe", "to_hex|from_hex", "--max-steps", "1", "--json"],
            b"a",
            false
        )["error"]["code"],
        "LIMIT_EXCEEDED"
    );
    assert_eq!(
        ok(&["pipe", "to_hex|from_hex", "--max-steps", "2"], b"a"),
        b"a"
    );
}
#[test]
fn oversized_recipe() {
    let raw = " ".repeat(1024 * 1024 + 1);
    assert_eq!(
        recipe_call(&raw, b"", false, false)["error"]["code"],
        "LIMIT_EXCEEDED"
    );
}
fn catalog_args(op: &str) -> &'static str {
    chef::registry::lookup(op).unwrap().metadata.example.args
}
fn variable(op: &str) -> bool {
    chef::registry::lookup(op)
        .unwrap()
        .metadata
        .example
        .variable_output
}
fn catalog_input(op: &str) -> Vec<u8> {
    let example = chef::registry::lookup(op).unwrap().metadata.example;
    if example.encoding == "hex" {
        hex::decode(example.input).unwrap()
    } else {
        example.input.as_bytes().to_vec()
    }
}
#[test]
fn catalog_consistency() {
    let v = agent(&["list", "--json"], b"", true);
    for name in v["operations"].as_array().unwrap() {
        let op = name.as_str().unwrap();
        let desc = agent(&["describe", op, "--json"], b"", true);
        assert_eq!(
            desc["output"],
            agent(
                &["run", op, "--args", catalog_args(op), "--json"],
                &catalog_input(op),
                true
            )["output"]["type"]
        );
    }
    assert_eq!(
        agent(&["describe", "To Hex", "--json"], b"", true)["args"]["bytes_per_line"]["default"],
        0
    );
}

#[test]
fn filtering_requires_explicit_opt_in() {
    for args in [
        json!([]),
        json!(["A-Za-z0-9+/="]),
        json!(["A-Za-z0-9+/=", false, false]),
    ] {
        let raw = json!([{"op":"From Base64","args":args}]).to_string();
        assert_eq!(
            recipe_call(&raw, b"S!Gk=", false, false)["error"]["code"],
            "INVALID_INPUT"
        );
    }
}
#[test]
fn output_limit_preserves_file() {
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(b"original").unwrap();
    let e = &agent(
        &[
            "run",
            "to_hex",
            "-o",
            f.path().to_str().unwrap(),
            "--max-output",
            "0",
            "--json",
        ],
        b"x",
        false,
    )["error"];
    assert_eq!(e["resource"], "output");
    assert_eq!(fs::read(f.path()).unwrap(), b"original");
}
#[test]
fn rejects_unsupported_base64_options() {
    for args in [
        json!(["custom"]),
        json!(["A-Za-z0-9+/=", true, true]),
        json!(["A-Za-z0-9+/=", 1]),
    ] {
        let raw = json!([{"op":"From Base64","args":args}]).to_string();
        assert_eq!(
            recipe_call(&raw, b"", false, true)["error"]["code"],
            "INVALID_ARGUMENT"
        );
    }
}

#[test]
fn registered_catalog_is_stable() {
    let ops = Value::from(vec![
        "to_base64",
        "from_base64",
        "to_hex",
        "from_hex",
        "utf8_decode",
        "utf8_encode",
        "to_base32",
        "from_base32",
        "url_encode",
        "url_decode",
        "uppercase",
        "lowercase",
        "reverse",
        "trim",
        "sha256",
        "sha384",
        "sha512",
        "sha3_256",
        "gzip",
        "gunzip",
        "zlib_deflate",
        "zlib_inflate",
        "json_format",
        "json_minify",
        "csv_to_json",
        "json_to_csv",
        "to_binary",
        "from_binary",
        "to_octal",
        "from_octal",
        "to_decimal",
        "from_decimal",
        "to_charcode",
        "from_charcode",
        "to_base",
        "from_base",
        "to_html_entity",
        "from_html_entity",
        "escape_unicode_characters",
        "unescape_unicode_characters",
        "to_base45",
        "from_base45",
        "normalise_unicode",
        "escape_string",
        "unescape_string",
        "remove_whitespace",
        "remove_null_bytes",
        "swap_case",
        "add_line_numbers",
        "remove_line_numbers",
        "sort",
        "unique",
        "head",
        "tail",
        "drop_bytes",
        "take_bytes",
        "swap_endianness",
        "count_occurrences",
        "find_replace",
        "regular_expression",
        "filter",
        "strings",
        "extract_email_addresses",
        "extract_urls",
        "extract_ip_addresses",
        "extract_mac_addresses",
        "from_unix_timestamp",
        "to_unix_timestamp",
        "unix_timestamp_to_windows_filetime",
        "windows_filetime_to_unix_timestamp",
        "raw_deflate",
        "raw_inflate",
        "detect_file_type",
        "entropy",
        "frequency_distribution",
        "byte_length",
        "json_pointer",
        "json_to_jsonl",
        "jsonl_to_json",
        "inspect_bytes",
        "fork",
        "subsection",
        "merge",
        "register",
        "label",
        "jump",
        "conditional_jump",
        "return",
        "comment",
        "magic",
        "yaml_to_json",
        "json_to_yaml",
        "to_messagepack",
        "from_messagepack",
        "cbor_encode",
        "cbor_decode",
        "xml_beautify",
        "xml_minify",
        "json_to_tsv",
        "tsv_to_json",
        "to_modhex",
        "from_modhex",
        "to_cobs",
        "from_cobs",
        "to_bcd",
        "from_bcd",
        "to_base58",
        "from_base58",
        "split",
        "wrap",
        "remove_ansi_escape_codes",
        "to_snake_case",
        "to_camel_case",
        "to_kebab_case",
        "alternating_caps",
        "levenshtein_distance",
        "hamming_distance",
        "chi_square",
        "analyse_uuid",
        "scan_for_embedded_files",
        "line_statistics",
        "to_base10",
        "from_base10",
        "sum",
        "subtract",
        "multiply",
        "divide",
        "mean",
        "median",
        "standard_deviation",
        "set_union",
        "set_intersection",
        "set_difference",
        "symmetric_difference",
        "convert_distance",
        "convert_area",
        "convert_mass",
        "convert_speed",
        "convert_data_units",
        "to_hexdump",
        "from_hexdump",
        "to_quoted_printable",
        "from_quoted_printable",
        "take_nth_bytes",
        "drop_nth_bytes",
        "pad_lines",
        "extract_dates",
        "extract_domains",
        "parse_objectid_timestamp",
        "parse_unix_file_permissions",
        "parse_colour_code",
        "bit_shift_left",
        "bit_shift_right",
        "rotate_left",
        "rotate_right",
        "bzip2_compress",
        "bzip2_decompress",
        "lz4_compress",
        "lz4_decompress",
        "lzma_compress",
        "lzma_decompress",
        "zip",
        "unzip",
        "tar",
        "untar",
        "to_base62",
        "from_base62",
        "to_base85",
        "from_base85",
        "to_float",
        "from_float",
        "varint_encode",
        "varint_decode",
        "to_punycode",
        "from_punycode",
        "encode_text",
        "decode_text",
        "to_braille",
        "from_braille",
        "to_hex_content",
        "from_hex_content",
        "remove_diacritics",
        "convert_to_nato_alphabet",
        "convert_leet_speak",
        "escape_smart_characters",
        "cartesian_product",
        "power_set",
        "strip_html_tags",
        "html_to_text",
        "to_case_insensitive_regex",
        "from_case_insensitive_regex",
        "expand_alphabet_range",
        "get_all_casings",
        "unicode_text_format",
        "parse_datetime",
        "translate_datetime_format",
        "datetime_delta",
        "haversine_distance",
        "md2",
        "md4",
        "md5",
        "sha1",
        "sha2",
        "sha3",
        "sm3",
        "keccak",
        "shake",
        "ripemd",
        "whirlpool",
        "blake2b",
        "blake2s",
        "blake3",
        "adler32_checksum",
        "fletcher8_checksum",
        "fletcher16_checksum",
        "fletcher32_checksum",
        "fletcher64_checksum",
        "crc_checksum",
        "tcp_ip_checksum",
        "xor_checksum",
        "luhn_checksum",
        "to_morse_code",
        "from_morse_code",
        "pem_to_hex",
        "hex_to_pem",
        "object_identifier_to_hex",
        "hex_to_object_identifier",
        "parse_tlv",
        "strip_http_headers",
        "dechunk_http_response",
        "parse_ipv4_header",
        "strip_ipv4_header",
        "parse_udp",
        "strip_udp_header",
        "parse_tcp",
        "strip_tcp_header",
        "parse_ethernet_frame",
        "parse_tls_record",
        "parse_ipv6_address",
        "parse_uri",
        "format_mac_addresses",
        "group_ip_addresses",
        "extract_file_paths",
        "css_selector",
        "render_markdown",
        "to_base92",
        "from_base92",
        "encode_netbios_name",
        "decode_netbios_name",
        "or",
        "and",
        "add",
        "sub",
        "xor",
        "not",
        "mod",
        "rot13",
        "rot47",
        "atbash_cipher",
        "substitute",
        "a1z26_cipher_encode",
        "a1z26_cipher_decode",
        "change_ip_format",
        "defang_url",
        "fang_url",
        "defang_ip_addresses",
        "extract_hashes",
        "murmurhash3",
        "extract_rgba",
        "generate_image",
        "render_image",
        "flip_image",
        "rotate_image",
        "invert_image",
        "image_opacity",
        "image_filter",
        "image_brightness_contrast",
        "image_hue_saturation_lightness",
        "view_bit_plane",
        "normalise_image",
        "dither_image",
        "crop_image",
        "resize_image",
        "contain_image",
        "cover_image",
        "blur_image",
        "sharpen_image",
        "convert_image_format",
        "affine_cipher_decode",
        "affine_cipher_encode",
        "amf_decode",
        "amf_encode",
        "bacon_cipher_decode",
        "bacon_cipher_encode",
        "bifid_cipher_decode",
        "bifid_cipher_encode",
        "caesar_box_cipher",
        "caret_m_decode",
        "cetacean_cipher_decode",
        "cetacean_cipher_encode",
        "convert_coordinate_format",
        "css_beautify",
        "css_minify",
        "diff",
        "elf_info",
        "extract_exif",
        "extract_files",
        "file_tree",
        "from_bech32",
        "fuzzy_match",
        "generic_code_beautify",
        "heatmap_chart",
        "hex_density_chart",
        "index_of_coincidence",
        "ipv6_transition_addresses",
        "lzstring_compress",
        "lzstring_decompress",
        "lznt1_decompress",
        "mime_decoding",
        "offset_checker",
        "parity_bit",
        "parse_ip_range",
        "parse_ssh_host_key",
        "parse_user_agent",
        "php_deserialize",
        "php_serialize",
        "rail_fence_cipher_decode",
        "rail_fence_cipher_encode",
        "rake",
        "remove_exif",
        "rison_decode",
        "rison_encode",
        "rot8000",
        "scatter_chart",
        "series_chart",
        "sql_beautify",
        "sql_minify",
        "syntax_highlighter",
        "text_integer_conversion",
        "to_bech32",
        "to_table",
        "xkcd_random_number",
        "javascript_beautify",
        "javascript_minify",
        "jpath_expression",
        "xpath_expression",
        "template",
        "generate_qr_code",
        "parse_qr_code",
        "split_colour_channels",
        "add_text_to_image",
        "randomize_colour_palette",
        "hmac",
        "streebog",
        "bson_serialise",
        "bson_deserialise",
        "p_list_viewer",
        "extract_audio_metadata",
        "extract_id3",
        "parse_asn1_hex_string",
        "parse_x509_certificate",
        "parse_x509_crl",
        "parse_csr",
        "protobuf_encode",
        "protobuf_decode",
        "generate_de_bruijn_sequence",
        "ja3_fingerprint",
        "ja3s_fingerprint",
        "ja4_fingerprint",
        "ja4server_fingerprint",
        "hassh_client_fingerprint",
        "hassh_server_fingerprint",
        "show_on_map",
        "extract_lsb",
        "show_base64_offsets",
        "generate_all_checksums",
        "ctph",
        "ssdeep",
        "compare_ctph_hashes",
        "compare_ssdeep_hashes",
        "analyse_hash",
        "jq",
        "jwt_decode",
        "aes_encrypt",
        "aes_decrypt",
        "aes_key_wrap",
        "aes_key_unwrap",
        "blowfish_encrypt",
        "blowfish_decrypt",
        "des_encrypt",
        "des_decrypt",
        "triple_des_encrypt",
        "triple_des_decrypt",
        "rc2_encrypt",
        "rc2_decrypt",
        "sm4_encrypt",
        "sm4_decrypt",
        "cmac",
        "chacha",
        "salsa20",
        "xsalsa20",
        "rabbit",
        "sha0",
        "snefru",
        "has_160",
        "derive_pbkdf2_key",
        "derive_hkdf_key",
        "derive_evp_key",
        "gost_hash",
        "generate_hotp",
        "rc4",
        "rc4_drop",
        "xxtea_encrypt",
        "xxtea_decrypt",
        "argon2",
        "bcrypt_parse",
        "scrypt",
        "enigma",
        "typex",
        "ecdsa_signature_conversion",
        "rc6_encrypt",
        "rc6_decrypt",
        "generate_uuid",
        "generate_lorem_ipsum",
        "get_time",
        "numberwang",
        "pseudo_random_integer_generator",
        "pseudo_random_number_generator",
        "shuffle",
        "bcrypt",
        "generate_totp",
        "ls47_encrypt",
        "ls47_decrypt",
        "public_key_from_certificate",
        "avro_to_json",
        "javascript_parser",
        "jwt_sign",
        "jwt_verify",
        "fernet_encrypt",
        "fernet_decrypt",
        "generate_ecdsa_key_pair",
        "ecdsa_sign",
        "ecdsa_verify",
        "public_key_from_private_key",
        "gost_encrypt",
        "gost_decrypt",
        "gost_key_wrap",
        "gost_key_unwrap",
        "gost_sign",
        "gost_verify",
        "sm2_encrypt",
        "sm2_decrypt",
        "generate_rsa_key_pair",
        "rsa_encrypt",
        "rsa_decrypt",
        "rsa_sign",
        "rsa_verify",
        "jwk_to_pem",
        "pem_to_jwk",
        "generate_pgp_key_pair",
        "pgp_encrypt",
        "pgp_decrypt",
        "pgp_encrypt_and_sign",
        "pgp_decrypt_and_verify",
        "pgp_verify",
        "disassemble_x86",
        "disassemble_arm",
        "optical_character_recognition",
        "generate_all_hashes",
        "lorenz",
        "sigaba",
        "md6",
        "argon2_compare",
        "bcrypt_compare",
        "ciphersaber2_decrypt",
        "ciphersaber2_encrypt",
        "flask_session_decode",
        "flask_session_sign",
        "flask_session_verify",
        "jsonata_query",
        "microsoft_script_decoder",
        "play_media",
        "sleep",
        "yara_rules",
        "http_request",
        "dns_over_https",
    ]);
    assert_eq!(agent(&["list", "--json"], b"", true)["operations"], ops);
    assert_eq!(
        agent(&["search", "To  Hex", "--json"], b"", true)["operations"],
        json!([
            "to_hex",
            "to_hexdump",
            "to_hex_content",
            "pem_to_hex",
            "object_identifier_to_hex"
        ])
    );
}
#[test]
fn standalone_schema_matches_description_for_every_operation() {
    for name in agent(&["list", "--json"], b"", true)["operations"]
        .as_array()
        .unwrap()
    {
        let op = name.as_str().unwrap();
        let schema: Value = serde_json::from_slice(&ok(&["schema", op], b"")).unwrap();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        let desc = agent(&["describe", op, "--json"], b"", true);
        assert_eq!(schema["properties"], desc["args"]);
        assert_eq!(
            agent(&["schema", op, "--json"], b"", true)["schema"],
            schema
        );
        let input = catalog_input(op);
        let explicit = invoke(&["run", op, "--args", "{}"], &input);
        let implicit = invoke(&["run", op], &input);
        assert_eq!(explicit.status.success(), implicit.status.success(), "{op}");
        if catalog_args(op) == "{}" {
            assert!(explicit.status.success(), "{op}");
        }
        if !variable(op) {
            assert_eq!(explicit.stdout, implicit.stdout, "{op}");
        }
        let bad = agent(
            &["run", op, "--args", r#"{"unknown":true}"#, "--json"],
            &input,
            false,
        );
        assert_eq!(bad["error"]["code"], "INVALID_ARGUMENT");
    }
}
#[test]
fn schema_has_typed_defaults() {
    let s = agent(&["schema", "To Hex", "--json"], b"", true);
    let p = &s["schema"]["properties"];
    assert_eq!(p["delimiter"]["enum"], json!(["Space", "Colon", "None"]));
    assert_eq!(p["delimiter"]["default"], "Space");
    assert_eq!(p["bytes_per_line"]["minimum"].as_f64(), Some(0.));
    assert_eq!(p["bytes_per_line"]["type"], "integer");
    let b = agent(&["describe", "from_base64", "--json"], b"", true);
    assert_eq!(b["args"]["remove_non_alphabet"]["type"], "boolean");
    assert_eq!(b["args"]["strict"]["const"], false);
    assert_eq!(b["args"]["alphabet"]["default"], "A-Za-z0-9+/=");
}
#[test]
fn named_args_and_positional_recipe_agree() {
    let result = agent(
        &[
            "run",
            "To Hex",
            "--args",
            r#"{"bytes_per_line":2,"delimiter":"Colon"}"#,
            "--json",
        ],
        b"abc",
        true,
    );
    assert_eq!(result["output"]["data"], "61:62\n63");
    let recipe = recipe_call(
        r#"[{"op":"To Hex","args":["Colon",2]}]"#,
        b"abc",
        true,
        false,
    );
    assert_eq!(result, recipe);
    assert_eq!(
        ok(
            &["run", "to_hex", "abc", "--args", r#"{"delimiter":"None"}"#],
            b""
        ),
        b"616263"
    );
    assert_eq!(
        ok(
            &[
                "run",
                "from_base64",
                "--args",
                r#"{"remove_non_alphabet":true}"#
            ],
            b"S!Gk="
        ),
        b"Hi"
    );
}
#[test]
fn typed_arguments_fail_before_io() {
    for (op, args) in [
        ("to_hex", r#"{"delimiter":"Comma"}"#),
        ("to_hex", r#"{"bytes_per_line":"1"}"#),
        ("to_hex", r#"{"bytes_per_line":-1}"#),
        ("to_hex", "[]"),
        ("to_hex", "null"),
        ("to_hex", "{"),
        ("utf8_decode", r#"{"extra":true}"#),
        ("from_base64", r#"{"strict":true}"#),
        ("from_base64", r#"{"remove_non_alphabet":1}"#),
    ] {
        let v = agent(
            &["run", op, "--args", args, "-i", "missing-xyz", "--json"],
            b"",
            false,
        );
        assert_eq!(v["error"]["code"], "INVALID_ARGUMENT", "{args}");
        assert_eq!(v["error"]["step"], 0);
        assert_eq!(v["error"]["operation"], op);
    }
}
#[test]
fn schema_unknown_operation() {
    assert_eq!(
        agent(&["schema", "missing", "--json"], b"", false)["error"]["code"],
        "UNKNOWN_OPERATION"
    );
}

#[test]
fn schema_integer_boundaries() {
    let s = agent(&["schema", "to_hex", "--json"], b"", true);
    assert_eq!(
        s["schema"]["properties"]["bytes_per_line"]["maximum"],
        json!(usize::MAX)
    );
    for n in ["2.0", "2e0", "2"] {
        let args = format!(r#"{{"bytes_per_line":{n}}}"#);
        assert_eq!(
            ok(&["run", "to_hex", "abc", "--args", &args], b""),
            b"61 62\n63"
        );
    }
    for n in ["2.5", "18446744073709551616", "-1.0"] {
        let args = format!(r#"{{"bytes_per_line":{n}}}"#);
        assert_eq!(
            agent(
                &["run", "to_hex", "abc", "--args", &args, "--json"],
                b"",
                false
            )["error"]["code"],
            "INVALID_ARGUMENT"
        );
    }
}

#[test]
fn recipe_schema_covers_registry_and_preserves_positions() {
    let raw = ok(&["schema", "recipe"], b"");
    let schema: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["type"], "array");
    assert_eq!(schema["minItems"], 1);
    assert_eq!(schema["maxItems"], 128);
    let ops = agent(&["list", "--json"], b"", true);
    let variants = schema["items"]["oneOf"].as_array().unwrap();
    assert_eq!(variants.len(), ops["operations"].as_array().unwrap().len());
    for (branch, op) in variants.iter().zip(ops["operations"].as_array().unwrap()) {
        assert_eq!(branch["title"], *op);
        assert_eq!(branch["additionalProperties"], false);
        assert_eq!(branch["required"], json!(["op"]));
        let args = &branch["properties"]["args"];
        assert_eq!(args["type"], "array");
        assert_eq!(args["items"], false);
        assert_eq!(
            args["maxItems"],
            agent(&["describe", op.as_str().unwrap(), "--json"], b"", true)["args"]
                .as_object()
                .unwrap()
                .len()
        );
        if op == "to_hex" {
            assert_eq!(args["prefixItems"][0]["default"], "Space");
            assert_eq!(args["prefixItems"][1]["type"], "integer");
        }
        if op == "from_base64" {
            assert_eq!(args["prefixItems"][1]["type"], "boolean");
            assert_eq!(args["prefixItems"][2]["const"], false);
        }
        if op == "utf8_decode" {
            assert!(args.get("prefixItems").is_none())
        }
    }
    assert_eq!(
        agent(
            &["schema", "recipe", "--json", "--max-steps", "3"],
            b"",
            true
        )["schema"]["maxItems"],
        3
    );
}
#[test]
fn trace_records_boundaries_without_payloads() {
    let v = agent(
        &["pipe", "To Base64 | from_base64", "--trace", "--json"],
        b"secret",
        true,
    );
    let trace = v["trace"].as_array().unwrap();
    assert_eq!(trace.len(), 2);
    assert!(!v["trace"].to_string().contains("secret"));
    assert!(!v["trace"].to_string().contains("c2VjcmV0"));
    for (i, (op, input, output, kind)) in [
        ("to_base64", 6, 8, "string"),
        ("from_base64", 8, 6, "bytes"),
    ]
    .iter()
    .enumerate()
    {
        let entry = &trace[i];
        assert_eq!(entry["step"], i);
        assert_eq!(entry["operation"], *op);
        assert_eq!(entry["ok"], true);
        assert_eq!(entry["input_bytes"], *input);
        assert_eq!(entry["output_bytes"], *output);
        assert_eq!(entry["output_type"], *kind);
        assert!(entry["elapsed_ns"].is_u64());
    }
    assert!(
        agent(&["run", "to_hex", "--json"], b"x", true)
            .get("trace")
            .is_none()
    );
}
#[test]
fn trace_stops_at_error() {
    let v = agent(
        &[
            "pipe",
            "utf8_decode | from_hex | to_hex",
            "--json",
            "--trace",
        ],
        b"wrong",
        false,
    );
    assert_eq!(v["trace"].as_array().unwrap().len(), 2);
    assert_eq!(v["trace"][1]["ok"], false);
    assert_eq!(v["trace"][1]["error_code"], "INVALID_INPUT");
    assert_eq!(v["trace"][1]["step"], v["error"]["step"]);
    assert!(v["trace"][1]["output_bytes"].is_null());
    let v = agent(
        &["run", "to_hex", "--max-output", "1", "--trace", "--json"],
        b"a",
        false,
    );
    assert_eq!(v["trace"][0]["error_code"], "LIMIT_EXCEEDED");
}
#[test]
fn human_trace_preserves_stdout() {
    let out = invoke(&["--trace", "base64", "decode", "AP8="], b"");
    assert!(out.status.success());
    assert_eq!(out.stdout, [0, 255]);
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("from_base64")
            && stderr.contains("4")
            && stderr.contains("2")
            && !stderr.contains("AP8=")
    );
}
#[test]
fn bake_trace_with_file_output() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let v = agent(
        &[
            "bake",
            "examples/decode.json",
            "--json",
            "--trace",
            "-o",
            out.to_str().unwrap(),
        ],
        b"SGk=",
        true,
    );
    assert_eq!(fs::read(out).unwrap(), b"48 69");
    assert_eq!(v["trace"][1]["output_bytes"], 5);
    assert!(v["output"].get("data").is_none());
}

#[test]
fn published_recipe_schema_matches_default_cli() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas/recipe.schema.json");
    let published: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let live: Value = serde_json::from_slice(&ok(&["schema", "recipe"], b"")).unwrap();
    assert_eq!(published, live);
}

#[test]
fn categories_partition_catalog() {
    let all = agent(&["list", "--json"], b"", true);
    let mut seen = Vec::new();
    let cats = agent(&["categories", "--json"], b"", true);
    assert_eq!(cats["categories"].as_array().unwrap().len(), 18);
    for cat in cats["categories"].as_array().unwrap() {
        let name = cat["name"].as_str().unwrap();
        let ops = agent(&["list", "--category", name, "--json"], b"", true);
        let names = ops["operations"].as_array().unwrap();
        assert_eq!(cat["count"], names.len());
        for op in names {
            assert!(!seen.contains(op));
            assert_eq!(
                agent(&["describe", op.as_str().unwrap(), "--json"], b"", true)["category"],
                name
            );
            seen.push(op.clone());
        }
    }
    assert_eq!(seen.len(), all["operations"].as_array().unwrap().len());
}
#[test]
fn keyword_category_and_errors() {
    let hashes = json!([
        "sha256",
        "sha384",
        "sha512",
        "sha3_256",
        "md2",
        "md4",
        "md5",
        "sha1",
        "sha2",
        "sha3",
        "sm3",
        "keccak",
        "shake",
        "ripemd",
        "whirlpool",
        "blake2b",
        "blake2s",
        "blake3",
        "generate_all_hashes",
        "md6"
    ]);
    assert_eq!(
        agent(
            &["search", "digest", "--category", "HASH", "--json"],
            b"",
            true
        )["operations"],
        hashes
    );
    assert_eq!(
        agent(&["search", "摘要", "--json"], b"", true)["operations"],
        hashes
    );
    assert_eq!(
        agent(
            &["search", "digest", "--category", "text", "--json"],
            b"",
            true
        )["operations"],
        json!([])
    );
    assert_eq!(
        agent(&["search", "percent", "--json"], b"", true)["operations"],
        json!(["url_encode", "url_decode", "resize_image"])
    );
    assert_eq!(
        agent(&["list", "--category", "invalid", "--json"], b"", false)["error"]["code"],
        "UNKNOWN_CATEGORY"
    );
    assert_eq!(
        agent(&["example", "missing", "--json"], b"", false)["error"]["code"],
        "UNKNOWN_OPERATION"
    );
}
#[test]
fn metadata_and_examples_replay() {
    for op in agent(&["list", "--json"], b"", true)["operations"]
        .as_array()
        .unwrap()
    {
        let name = op.as_str().unwrap();
        let desc = agent(&["describe", name, "--json"], b"", true);
        assert!(desc["description"].as_str().unwrap().len() > 12);
        assert!(!desc["tags"].as_array().unwrap().is_empty());
        let example = agent(&["example", name, "--json"], b"", true);
        assert_eq!(example["example"], desc["example"]);
        let raw = example["example"]["input"].as_str().unwrap();
        let input = match example["example"]["encoding"].as_str().unwrap() {
            "hex" => hex::decode(raw).unwrap(),
            "text" => raw.as_bytes().to_vec(),
            _ => panic!(),
        };
        let result = agent(
            &["run", name, "--args", catalog_args(name), "--json"],
            &input,
            true,
        );
        if variable(name) {
            assert_eq!(result["output"]["type"], example["output"]["type"])
        } else {
            assert_eq!(result["output"], example["output"], "{name}");
        }
        assert!(result["meta"]["output_bytes"].as_u64().unwrap() > 0);
    }
}
#[test]
fn skill_walkthrough() {
    let skill = fs::read_to_string("skills/chef/SKILL.md").unwrap();
    let mut count = 0;
    for line in skill.lines().filter_map(|l| l.strip_prefix("chef ")) {
        let args: Vec<_> = line.split_ascii_whitespace().collect();
        assert!(args.contains(&"--json"));
        let result = agent(&args, b"", true);
        if args.starts_with(&["recipe", "run"]) {
            assert_eq!(result["output"]["data"], "Hello")
        }
        count += 1;
    }
    assert!(count >= 5);
}
#[test]
fn tui_rejects_non_terminal() {
    let output = invoke(&["tui"], b"");
    assert!(!output.status.success() && output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("terminal"));
    assert_eq!(
        agent(&["tui", "--json"], b"", false)["error"]["code"],
        "USAGE"
    );
}

#[test]
fn human_help_links_to_runnable_example() {
    let help = String::from_utf8(ok(&["describe", "From Base64"], b"")).unwrap();
    assert!(help.contains("chef example from_base64"));
    assert!(help.contains("bytes -> bytes"));
    let desc = agent(&["describe", "To Hex", "--json"], b"", true);
    assert_eq!(desc["arg_order"], json!(["delimiter", "bytes_per_line"]));
}

#[test]
fn disabled_recipe_schema_and_execution() {
    let raw = r#"[{"op":"from_hex","disabled":true},{"op":"uppercase"}]"#;
    let v = recipe_call(raw, b"hello", true, false);
    assert_eq!(v["output"]["data"], "HELLO");
    assert_eq!(v["meta"]["steps"], 1);
    let e = recipe_call(r#"[{"op":"trim","disabled":1}]"#, b"", false, true);
    assert_eq!(e["error"]["code"], "INVALID_ARGUMENT");
    let v = recipe_call(
        r#"[{"op":"trim","disabled":true},{"op":"from_hex"}]"#,
        b"X",
        false,
        false,
    );
    assert_eq!(v["error"]["step"], 1);
    let schema = agent(&["schema", "recipe", "--json"], b"", true);
    assert_eq!(
        schema["schema"]["items"]["oneOf"][0]["properties"]["disabled"]["type"],
        "boolean"
    );
}

#[test]
fn direct_commands_support_named_parameters_and_global_options() {
    let r = agent(
        &["sha256", "abc", "--args", r#"{"uppercase":true}"#, "--json"],
        b"",
        true,
    );
    assert_eq!(
        r["output"]["data"],
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
    );
    let r = agent(
        &["--json", "--max-output", "3", "sha256", "abc"],
        b"",
        false,
    );
    assert_eq!(r["error"]["code"], "LIMIT_EXCEEDED");
    assert_eq!(ok(&["to_hex", "--", "--json"], b""), b"2d 2d 6a 73 6f 6e");
    let r = agent(
        &["sha256", "--args", "{}", "--trace", "--json"],
        b"abc",
        true,
    );
    assert_eq!(r["trace"][0]["operation"], "sha256");
    let help = String::from_utf8(ok(&["sha256", "--help"], b"")).unwrap();
    assert!(help.contains("--args") && help.contains("SHA-256"));
}
#[test]
fn named_and_positional_run_agree_for_every_operation() {
    for &name in chef::registry::names().unwrap() {
        let data = catalog_input(name);
        if variable(name) {
            for args in [
                &["run", "--op", name, "--args", catalog_args(name)][..],
                &["run", name, "--args", catalog_args(name)][..],
            ] {
                assert!(!ok(args, &data).is_empty())
            }
            continue;
        }
        assert_eq!(
            ok(&["run", "--op", name, "--args", catalog_args(name)], &data),
            ok(&["run", name, "--args", catalog_args(name)], &data),
            "{name}"
        );
    }
}

#[test]
fn audit_reports_every_incompatible_step_without_running() {
    let f = tempfile::NamedTempFile::new().unwrap();
    let p = f.path().to_str().unwrap();
    fs::write(p,r#"[{"op":"From Hex"},{"op":"Not Here","disabled":true},{"op":"to_base","args":[50]},{"op":"trim","extra":1}]"#).unwrap();
    let v = agent(&["audit", p, "--json"], b"not hex", true);
    assert_eq!(v["compatible"], false);
    assert_eq!(v["steps"], 4);
    let issues = v["issues"].as_array().unwrap();
    assert_eq!(issues.len(), 3);
    for (i, x) in issues.iter().enumerate() {
        assert_eq!(x["step"], i + 1)
    }
    assert_eq!(issues[0]["code"], "UNKNOWN_OPERATION");
    assert_eq!(issues[1]["code"], "INVALID_ARGUMENT");
    assert_eq!(
        agent(&["audit", p, "--max-steps", "2", "--json"], b"", false)["error"]["code"],
        "LIMIT_EXCEEDED"
    );
    assert!(
        String::from_utf8(ok(&["audit", p], b""))
            .unwrap()
            .contains("Not Here")
    );
    fs::write(p, r#"[{"op":"From Hex"}]"#).unwrap();
    assert_eq!(
        agent(&["audit", p, "--json"], b"zz", true)["compatible"],
        true
    );
    fs::write(p, "[]").unwrap();
    assert_eq!(
        agent(&["audit", p, "--json"], b"", false)["error"]["code"],
        "INVALID_ARGUMENT"
    );
}

#[test]
fn upstream_flow_and_aliases() {
    let f = tempfile::NamedTempFile::new().unwrap();
    let path = f.path().to_str().unwrap();
    fs::write(path,r#"[{"op":"Fork","args":["\\n"," | ",false]},{"op":"To Upper case"},{"op":"Find / Replace","args":["A","Z"]},{"op":"Merge","args":[true]},{"op":"Return"},{"op":"To Lower case"}]"#).unwrap();
    let v = agent(&["bake", path, "--trace", "--json"], b"ab\nca", true);
    assert_eq!(v["output"]["data"], "ZB | CZ");
    assert_eq!(
        v["trace"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["step"] == 1)
            .count(),
        2
    );
    assert_eq!(v["meta"]["steps"], 7);
    assert_eq!(
        agent(&["describe", "JSON Beautify", "--json"], b"", true)["name"],
        "json_format"
    );
}

#[test]
fn grouped_cli_contract() {
    for (args, input, expected) in [
        (
            vec!["encode", "--format", "base64", "hello"],
            "",
            "aGVsbG8=",
        ),
        (vec!["decode", "--format", "hex", "4869"], "", "Hi"),
        (vec!["text", "--action", "uppercase", "hello"], "", "HELLO"),
        (
            vec!["extract", "--type", "email"],
            "a@example.org",
            "a@example.org",
        ),
        (vec!["analyze", "--type", "entropy", "ab"], "", "1.000000"),
        (
            vec!["time", "--action", "from_unix_timestamp", "-1"],
            "",
            "1969-12-31T23:59:59Z",
        ),
        (
            vec!["convert", "--from", "yaml", "--to", "json", "a: 1"],
            "",
            r#"{"a":1}"#,
        ),
        (
            vec!["convert", "--from", "csv", "--to", "tsv"],
            "a,b",
            "a\tb\n",
        ),
        (
            vec![
                "encode",
                "--format",
                "hex",
                "--args",
                r#"{"delimiter":"None"}"#,
                "Hi",
            ],
            "",
            "4869",
        ),
        (vec!["run", "--op", "reverse", "abc"], "", "cba"),
        (vec!["run", "--op", "reverse", "--", "--json"], "", "nosj--"),
    ] {
        assert_eq!(ok(&args, input.as_bytes()), expected.as_bytes(), "{args:?}")
    }
    let digest = agent(
        &[
            "--json",
            "hash",
            "--algorithm",
            "sha256",
            "abc",
            "--uppercase",
        ],
        b"",
        true,
    );
    assert_eq!(
        digest,
        agent(
            &["sha256", "abc", "--args", r#"{"uppercase":true}"#, "--json"],
            b"",
            true
        )
    );
    let gz = ok(&["compress", "--format", "gzip"], b"abc");
    assert_eq!(ok(&["decompress", "--format", "gzip"], &gz), b"abc");
    for args in [
        vec!["fork"],
        vec!["line_statistics"],
        vec!["text", "--action", "sha256"],
        vec!["hash", "--algorithm", "reverse"],
        vec!["convert", "--from", "csv"],
        vec!["run", "--op", "reverse", "a", "b"],
        vec![
            "hash",
            "--algorithm",
            "sha256",
            "--uppercase",
            "--args",
            r#"{"uppercase":false}"#,
        ],
    ] {
        let mut args = args;
        args.push("--json");
        agent(&args, b"", false);
    }
    let help = String::from_utf8(ok(&["--help"], b"")).unwrap();
    for key in [
        "encode", "decode", "analyze", "ops", "recipe", "convert", "hash", "time", "extract",
    ] {
        assert!(help.contains(key), "{key}")
    }
    assert!(!help.contains("json_to_tsv"));
    assert!(
        String::from_utf8(ok(&["encode", "--help"], b""))
            .unwrap()
            .contains("base58")
    );
}
#[test]
fn grouped_discovery_and_recipes() {
    for args in [
        vec!["list", "--category", "text"],
        vec!["categories"],
        vec!["describe", "sha256"],
        vec!["schema", "sha256"],
        vec!["search", "gzip"],
        vec!["example", "sha256"],
    ] {
        let mut old = args.clone();
        old.push("--json");
        let mut new = vec!["ops"];
        new.extend(&old);
        assert_eq!(agent(&new, b"", true), agent(&old, b"", true));
    }
    let d = agent(&["ops", "describe", "to_hex", "--json"], b"", true);
    assert_eq!(d["cli"], "chef encode --format hex");
    for (action, old) in [
        ("run", "bake"),
        ("validate", "validate"),
        ("audit", "audit"),
    ] {
        assert_eq!(
            agent(
                &["recipe", action, "examples/decode.json", "--json"],
                b"SGVsbG8=",
                true
            ),
            agent(&[old, "examples/decode.json", "--json"], b"SGVsbG8=", true)
        );
    }
    assert!(agent(&["recipe", "schema", "--json"], b"", true)["schema"].is_object());
    let data = agent(
        &[
            "convert", "--from", "csv", "--to", "tsv", "--trace", "--json",
        ],
        b"a,b",
        true,
    );
    assert_eq!(data["trace"].as_array().unwrap().len(), 2);
}

#[test]
fn new_category_selectors() {
    assert_eq!(
        ok(
            &[
                "convert",
                "--action",
                "distance",
                "2",
                "--args",
                r#"{"from":"km","to":"m"}"#
            ],
            b""
        ),
        b"2000"
    );
    assert_eq!(ok(&["analyze", "--type", "median", "3 1 2"], b""), b"2");
    assert_eq!(
        ok(&["extract", "--type", "domains", "a.org"], b""),
        b"a.org"
    );
    assert_eq!(
        ok(&["encode", "--format", "quoted_printable", "a=b"], b""),
        b"a=3Db"
    );
}

#[test]
fn archive_routes_and_character_sets() {
    for format in ["bzip2", "lzma", "lz4", "tar", "zip"] {
        let data = ok(&["compress", "--format", format], b"hello");
        assert_eq!(ok(&["decompress", "--format", format], &data), b"hello");
    }
    assert_eq!(
        ok(
            &[
                "encode",
                "--format",
                "text",
                "--args",
                r#"{"encoding":"UTF-16BE"}"#,
                "AB"
            ],
            b""
        ),
        b"\0A\0B"
    );
    assert_eq!(ok(&["decode", "--format", "varint"], &[0xac, 2]), b"300");
    assert_eq!(
        ok(&["text", "--action", "remove_diacritics", "café"], b""),
        b"cafe"
    );
    assert_eq!(
        ok(
            &["time", "--action", "parse_datetime", "01/01/1970 00:00:00"],
            b""
        ),
        b"1970-01-01T00:00:00Z"
    );
}

#[test]
fn batch_selectors_and_upstream_names() {
    assert_eq!(
        ok(&["hash", "--algorithm", "md5", "abc", "--uppercase"], b""),
        b"900150983CD24FB0D6963F7D28E17F72"
    );
    assert_eq!(
        ok(&["analyze", "--type", "adler32_checksum", "123456789"], b""),
        b"091e01de"
    );
    assert_eq!(
        ok(
            &["analyze", "--type", "strip_udp_header"],
            &[0, 0, 0, 0, 0, 9, 0, 0, 65]
        ),
        b"A"
    );
    assert_eq!(
        ok(&["encode", "--format", "morse_code", "SOS"], b""),
        b"... --- ..."
    );
    assert_eq!(
        ok(
            &["convert", "--action", "object_identifier_to_hex", "2.999.3"],
            b""
        ),
        b"883703"
    );
    for op in [
        "Fletcher-16 Checksum",
        "TCP/IP Checksum",
        "Adler-32 Checksum",
        "Parse IPv4 header",
        "BLAKE2b",
        "CSS selector",
    ] {
        assert_eq!(
            agent(&["ops", "describe", op, "--json"], b"", true)["ok"],
            true
        );
    }
}
#[test]
fn image_and_byte_routes() {
    assert_eq!(ok(&["encode", "--format", "base92", "AB"], b""), b"8y2");
    assert_eq!(
        ok(
            &[
                "convert",
                "--action",
                "xor",
                "ABC",
                "--args",
                r#"{"key":"20"}"#
            ],
            b""
        ),
        b"abc"
    );
    let p = ok(
        &[
            "image",
            "--action",
            "generate",
            "--args",
            r#"{"mode":"RGB","scale":1,"width":1}"#,
        ],
        &[10, 20, 30],
    );
    assert_eq!(ok(&["image", "--action", "rgba"], &p), b"10,20,30,255");
}

#[test]
fn extracted_selectors() {
    assert_eq!(
        ok(&["code", "--action", "css_minify", "a { color: red }"], b""),
        b"a{color:red}"
    );
    assert_eq!(
        ok(
            &[
                "compress",
                "--format",
                "lzstring",
                "hello",
                "--args",
                r#"{"compression_format":"Base64"}"#
            ],
            b""
        ),
        b"BYUwNmD2Q==="
    );
    assert_eq!(
        ok(&["convert", "--action", "rison_encode", r#"{"a":1}"#], b""),
        b"(a:1)"
    );
    let q = ok(&["image", "--action", "generate_qr_code", "Chef"], b"");
    assert_eq!(ok(&["image", "--action", "parse_qr_code"], &q), b"Chef");
    assert!(
        ok(&["chart", "--type", "scatter", "x,y\n1,2\n3,4"], b"")
            .windows(4)
            .any(|w| w == b"<svg")
    );
}

#[test]
fn ported_hash_selectors() {
    for name in ["streebog", "hmac"] {
        let plain = ok(&["hash", "--algorithm", name, "abc"], b"");
        assert_eq!(
            ok(&["hash", "--algorithm", name, "abc", "--uppercase"], b""),
            plain.to_ascii_uppercase()
        );
    }
}

#[test]
fn crypto_selectors() {
    let e = agent(&["ops", "example", "aes_encrypt", "--json"], b"", true);
    assert!(e["example"]["args"]["key"].is_string());
    assert_eq!(
        ok(
            &[
                "crypto",
                "--action",
                "rc4",
                "Plaintext",
                "--args",
                r#"{"key":"Key"}"#
            ],
            b""
        ),
        b"bbf316e8d940af0ad3"
    );
    assert!(
        !invoke(&["crypto", "--action", "aes_encrypt", "abc"], b"")
            .status
            .success()
    );
}

#[test]
fn categorized_local_analysis() {
    agent(
        &["code", "--action", "disassemble_x86", "90", "--json"],
        b"",
        true,
    );
    agent(
        &["crypto", "--action", "rsa_encrypt", "abc", "--json"],
        b"",
        false,
    );
    agent(
        &[
            "hash",
            "--algorithm",
            "generate_all_hashes",
            "abc",
            "--json",
        ],
        b"",
        true,
    );
}

#[test]
fn key_format_routes() {
    let pem = agent(&["ops", "describe", "pem_to_jwk", "--json"], b"", true)["example"]["input"]
        .as_str()
        .unwrap()
        .to_owned();
    let jwk = ok(&["convert", "--from", "pem", "--to", "jwk"], pem.as_bytes());
    let result = ok(&["convert", "--from", "jwk", "--to", "pem"], &jwk);
    assert_eq!(String::from_utf8(result).unwrap().trim(), pem.trim());
}

#[test]
fn local_analysis_routes() {
    for (group, flag, n) in [
        ("analyze", "--type", "jsonata_query"),
        ("analyze", "--type", "yara_rules"),
        ("time", "--action", "sleep"),
        ("convert", "--action", "play_media"),
        ("crypto", "--action", "bcrypt_compare"),
    ] {
        let desc = agent(&["ops", "describe", n, "--json"], b"", true);
        assert_eq!(desc["cli"], format!("chef {group} {flag} {n}"));
    }
}

#[test]
fn network_permission_and_loopback() {
    use std::io::Read;
    use std::net::TcpListener;
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/sample", server.local_addr().unwrap());
    let request = |allowed: &str| {
        Command::new(env!("CARGO_BIN_EXE_chef"))
            .env("CHEF_ALLOWED_URL", allowed)
            .args([
                "analyze",
                "--type",
                "http_request",
                "--args",
                &json!({"url":endpoint,"send":true}).to_string(),
            ])
            .output()
            .unwrap()
    };
    assert!(!request("https://example.invalid").status.success());
    let handle = std::thread::spawn(move || {
        let (mut s, _) = server.accept().unwrap();
        let mut buf = [0u8; 1024];
        let len = s.read(&mut buf).unwrap();
        assert!(buf[..len].starts_with(b"GET /sample "));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nHello")
            .unwrap();
    });
    let out = request(&endpoint);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stdout, b"Hello");
    handle.join().unwrap();
}
