use chef::{
    engine::{DEFAULT_BYTES, Plan, Step, recipe},
    registry::{self, Arguments},
};
use proptest::prelude::*;
use serde_json::{Value, json};
fn plan(name: &str) -> Plan {
    Plan::compile(
        &[Step {
            disabled: false,
            name,
            args: Arguments::Named("{}"),
        }],
        1,
    )
    .unwrap()
}
fn run(name: &str, data: &[u8]) -> Vec<u8> {
    plan(name).execute(data.to_vec(), DEFAULT_BYTES).unwrap().0
}
fn malformed(op: &str, input: &[u8]) {
    let e = plan(op).execute(input.to_vec(), DEFAULT_BYTES).unwrap_err();
    assert_eq!(e["code"], "INVALID_INPUT", "{op} {input:?}");
    assert_eq!(e["step"], 0);
}
macro_rules! vector{
 ($op:ident,$input:expr,$output:expr)=> {
 #[test]
 fn $op(){
 let name=stringify!($op).trim_start_matches("r#");
 let input:&[u8]=$input;
 let expected:&[u8]=$output;
 assert_eq!(run(name,input),expected);
 let raw=json!([{"op":name,"args":[]}]);
 let plan=Plan::compile(&recipe(&raw).unwrap(),1).unwrap();
 assert_eq!(plan.execute(input.to_vec(),expected.len()).unwrap().0,expected);
 let e=plan.execute(input.to_vec(),expected.len()-1).unwrap_err();
 assert_eq!(e["code"],"LIMIT_EXCEEDED");
 assert_eq!(e["operation"],name);
 let bad=json!([{"op":name,"args":[{}]}]);
 assert_eq!(Plan::compile(&recipe(&bad).unwrap(),1).err().unwrap()["code"],"INVALID_ARGUMENT");
 }
 }
}
vector!(to_base64, b"foobar", b"Zm9vYmFy");
vector!(from_base64, b"Zm9vYmFy", b"foobar");
vector!(to_hex, b"foo", b"66 6f 6f");
vector!(from_hex, b"66 6f 6f", b"foo");
vector!(utf8_encode, "€".as_bytes(), b"\xe2\x82\xac");
vector!(utf8_decode, b"\xe2\x82\xac", "€".as_bytes());
vector!(to_base32, b"foobar", b"MZXW6YTBOI======");
vector!(from_base32, b"MZXW6YTBOI======", b"foobar");
vector!(
    url_encode,
    "a+b /?~你".as_bytes(),
    b"a%2Bb%20%2F%3F~%E4%BD%A0"
);
vector!(
    url_decode,
    b"a+b%20%2F%3F~%E4%BD%A0",
    "a+b /?~你".as_bytes()
);
vector!(uppercase, "Straße".as_bytes(), b"STRASSE");
vector!(lowercase, "ΟΣ".as_bytes(), "ος".as_bytes());
vector!(reverse, "你🌍a".as_bytes(), "a🌍你".as_bytes());
vector!(trim, "\u{3000} a b \t\r\n".as_bytes(), b"a b");
vector!(
    sha256,
    b"abc",
    b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
);
vector!(sha384,b"abc",b"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
vector!(sha512,b"abc",b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
vector!(
    sha3_256,
    b"abc",
    b"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
);
vector!(
    gzip,
    b"hello",
    &hex::decode("1f8b08000000000000ffcb48cdc9c9070086a6103605000000").unwrap()
);
vector!(
    gunzip,
    &hex::decode("1f8b080000000000020acb48cdc9c9070086a6103605000000").unwrap(),
    b"hello"
);
vector!(
    zlib_deflate,
    b"hello",
    &hex::decode("789ccb48cdc9c90700062c0215").unwrap()
);
vector!(
    zlib_inflate,
    &hex::decode("789ccb48cdc9c90700062c0215").unwrap(),
    b"hello"
);
vector!(
    json_format,
    br#"{"z":true,"a":null}"#,
    b"{\n  \"z\": true,\n  \"a\": null\n}"
);
vector!(
    json_minify,
    br#" { "a": 1, "b": "a b" } "#,
    br#"{"a":1,"b":"a b"}"#
);
const CSV: &[u8] = b"a,b\r\n\"x,y\",\"say \"\"hi\"\"\"\r\n";
const TABLE: &[u8] = br#"[["a","b"],["x,y","say \"hi\""]]"#;
vector!(csv_to_json, CSV, TABLE);
vector!(json_to_csv, TABLE, CSV);

#[test]
fn rejected_inputs() {
    for op in [
        "uppercase",
        "lowercase",
        "reverse",
        "trim",
        "utf8_decode",
        "utf8_encode",
        "csv_to_json",
    ] {
        malformed(op, b"\xff")
    }
    for op in ["json_format", "json_minify", "json_to_csv"] {
        malformed(op, b"{bad")
    }
    for data in [b"{}".as_slice(), b"[[1]]", b"[[]]", br#"[["a"],["b","c"]]"#] {
        malformed("json_to_csv", data)
    }
    malformed("csv_to_json", b"a,b\nc\n");
    for data in ["%", "%af%3", "%0G", "%ZZ"] {
        malformed("url_decode", data.as_bytes())
    }
    for data in ["!", "MY", "MZ======"] {
        malformed("from_base32", data.as_bytes())
    }
}
#[test]
fn compressed_data_integrity_and_limits() {
    for (enc, dec) in [("gzip", "gunzip"), ("zlib_deflate", "zlib_inflate")] {
        let mut data = run(enc, &vec![0; 100_000]);
        assert_eq!(
            plan(dec).execute(data.clone(), 50).unwrap_err()["code"],
            "LIMIT_EXCEEDED"
        );
        malformed(dec, b"");
        malformed(dec, &data[..data.len() - 1]);
        data.push(0);
        malformed(dec, &data);
        data.pop();
        *data.last_mut().unwrap() ^= 1;
        malformed(dec, &data);
    }
    assert_eq!(
        run("gunzip", &[run("gzip", b"a"), run("gzip", b"b")].concat()),
        b"ab"
    );
}

const PAIRS: [(&str, &str); 6] = [
    ("to_base32", "from_base32"),
    ("url_encode", "url_decode"),
    ("gzip", "gunzip"),
    ("zlib_deflate", "zlib_inflate"),
    ("to_hex", "from_hex"),
    ("to_base64", "from_base64"),
];
const HASHES: [(&str, usize); 4] = [
    ("sha256", 64),
    ("sha384", 96),
    ("sha512", 128),
    ("sha3_256", 64),
];
#[test]
fn properties_cover_entire_catalog() {
    let mut covered: Vec<_> = PAIRS
        .iter()
        .flat_map(|&(a, b)| [a, b])
        .chain(HASHES.iter().map(|x| x.0))
        .chain(RASTER.iter().copied())
        .chain([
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
        ])
        .chain([
            "uppercase",
            "lowercase",
            "reverse",
            "trim",
            "utf8_encode",
            "utf8_decode",
            "json_format",
            "json_minify",
            "json_to_csv",
            "csv_to_json",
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
        ])
        .collect();
    let added: Vec<Value> = serde_json::from_str(include_str!("ported/cases.json")).unwrap();
    let crypto: Vec<Value> = serde_json::from_str(include_str!("ported/crypto.json")).unwrap();
    covered.extend(crypto.iter().map(|v| v["name"].as_str().unwrap()));
    covered.extend(added.iter().map(|v| v["name"].as_str().unwrap()));
    covered.sort();
    let mut ops = registry::names().unwrap().to_vec();
    ops.sort();
    assert_eq!(covered, ops);
}
proptest! {
 #[test]
 fn binary_pairs(data in prop::collection::vec(any::<u8>(),0..2048)){
    for (enc,dec) in PAIRS{
        let coded=run(enc,&data);
        prop_assert_eq!(run(dec,&coded),&data[..],"{}",enc);
    }
 }
 #[test]
 fn digest_properties(data in prop::collection::vec(any::<u8>(),0..1024)){
    for (op,len) in HASHES{
        let digest=run(op,&data);
        prop_assert_eq!(digest.len(),len);
        prop_assert!(digest.iter().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
        let raw=json!([{"op":op,"args":[true]}]);
        let upper=Plan::compile(&recipe(&raw).unwrap(),1).unwrap().execute(data.clone(),len).unwrap().0;
        prop_assert_eq!(upper,digest.to_ascii_uppercase());
    }
 }
 #[test]
 fn text_properties(s in any::<String>()){
    let bytes=s.as_bytes();
    prop_assert_eq!(run("utf8_decode",&run("utf8_encode",bytes)),bytes);
    prop_assert_eq!(run("reverse",&run("reverse",bytes)),bytes);
    for op in ["uppercase","lowercase","trim"]{
        let out=run(op,bytes);
        prop_assert_eq!(run(op,&out),out);
    }
 }
 #[test]
 fn json_semantics(s in any::<String>(), numbers in prop::collection::vec(any::<i32>(),0..15)){
    let object=json!({"s":s,"array":numbers,"bool":false,"none":null});
    for op in ["json_format","json_minify"]{
        let out=run(op,object.to_string().as_bytes());
        prop_assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(),object.clone());
        prop_assert_eq!(run(op,&out),out);
    }
 }
 #[test]
 fn csv_roundtrip(rows in prop::collection::vec(("[a-z,\"\r\n你]{0,20}",any::<String>()),0..10)){
    let table=serde_json::to_vec(&rows).unwrap();
    let out=run("csv_to_json",&run("json_to_csv",&table));
    prop_assert_eq!(out,table);
 }
}

#[test]
fn json_layout_preserves_numbers_and_keys() {
    let compact = br#"{"n":123456789012345678901234567890,"n":1.2500,"s":" , } \" \\ ["}"#;
    assert_eq!(run("json_minify", &run("json_format", compact)), compact);
    for op in ["json_minify", "json_format"] {
        malformed(op, b"true false");
        malformed(op, b"\"\xff\"");
    }
}
#[test]
fn csv_rejects_incomplete_quote() {
    malformed("csv_to_json", b"a,b\r\n1,\"oops");
}

#[test]
fn csv_leading_bom_as_field_data() {
    for raw in [
        r#"[["﻿name","other"]]"#,
        r#"[[""]]"#,
        r#"[["a\nb","b"],["",""]]"#,
    ] {
        let csv = run("json_to_csv", raw.as_bytes());
        assert_eq!(run("csv_to_json", &csv), raw.as_bytes());
    }
    assert_eq!(
        run("csv_to_json", b"\xef\xbb\xbf\"name\",x"),
        br#"[["name","x"]]"#
    );
}
#[test]
fn full_recipe_across_categories() {
    let raw: Value =
        serde_json::from_str(&std::fs::read_to_string("examples/table-digest.json").unwrap())
            .unwrap();
    let steps = recipe(&raw).unwrap();
    let mut trace = vec![];
    let payload = run("to_base32", &run("gzip", CSV));
    let (out, text) = Plan::compile(&steps, 10)
        .unwrap()
        .execute_traced(payload, DEFAULT_BYTES, Some(&mut trace))
        .unwrap();
    assert!(text);
    assert_eq!(trace.len(), steps.len());
    assert_eq!(out, run("sha256", TABLE).to_ascii_uppercase());
}
vector!(to_binary, "A".as_bytes(), "01000001".as_bytes());
vector!(from_binary, "01000001".as_bytes(), "A".as_bytes());
vector!(to_octal, "A".as_bytes(), "101".as_bytes());
vector!(from_octal, "101".as_bytes(), "A".as_bytes());
vector!(to_decimal, "AB".as_bytes(), "65 66".as_bytes());
vector!(from_decimal, "65 66".as_bytes(), "AB".as_bytes());
vector!(to_charcode, "A你".as_bytes(), "41 4f60".as_bytes());
vector!(from_charcode, "41 4f60".as_bytes(), "A你".as_bytes());
vector!(to_base, "255".as_bytes(), "ff".as_bytes());
vector!(from_base, "ff".as_bytes(), "255".as_bytes());
vector!(
    to_html_entity,
    "<a&b>".as_bytes(),
    "&lt;a&amp;b&gt;".as_bytes()
);
vector!(
    from_html_entity,
    "&lt;a&amp;b&gt;".as_bytes(),
    "<a&b>".as_bytes()
);
vector!(
    escape_unicode_characters,
    "A你".as_bytes(),
    "A\\u4f60".as_bytes()
);
vector!(
    unescape_unicode_characters,
    "A\\u4f60".as_bytes(),
    "A你".as_bytes()
);
vector!(to_base45, "AB".as_bytes(), "BB8".as_bytes());
vector!(from_base45, "BB8".as_bytes(), "AB".as_bytes());
vector!(normalise_unicode, "é".as_bytes(), "é".as_bytes());
vector!(escape_string, "a\nb".as_bytes(), "\"a\\nb\"".as_bytes());
vector!(unescape_string, "\"a\\nb\"".as_bytes(), "a\nb".as_bytes());
vector!(remove_whitespace, " A \tB\n".as_bytes(), "AB".as_bytes());
vector!(remove_null_bytes, "ABC".as_bytes(), "ABC".as_bytes());
vector!(swap_case, "AbC".as_bytes(), "aBc".as_bytes());
vector!(add_line_numbers, "a\nb".as_bytes(), "1: a\n2: b".as_bytes());
vector!(
    remove_line_numbers,
    "1: a\n2: b".as_bytes(),
    "a\nb".as_bytes()
);
vector!(sort, "b\na".as_bytes(), "a\nb".as_bytes());
vector!(unique, "b\na\nb".as_bytes(), "b\na".as_bytes());
vector!(head, "a\nb".as_bytes(), "a\nb".as_bytes());
vector!(tail, "a\nb".as_bytes(), "a\nb".as_bytes());
vector!(drop_bytes, "abc".as_bytes(), "bc".as_bytes());
vector!(take_bytes, "abc".as_bytes(), "a".as_bytes());
vector!(swap_endianness, "ABCD".as_bytes(), "BADC".as_bytes());
vector!(
    count_occurrences,
    "one two three".as_bytes(),
    "2".as_bytes()
);
vector!(find_replace, "a b".as_bytes(), "a_b".as_bytes());
vector!(
    regular_expression,
    "a12 b34".as_bytes(),
    "12\n34".as_bytes()
);
vector!(filter, "alpha\n123".as_bytes(), "123".as_bytes());
vector!(strings, "hello".as_bytes(), "hello".as_bytes());
vector!(
    extract_email_addresses,
    "Contact a@example.org".as_bytes(),
    "a@example.org".as_bytes()
);
vector!(
    extract_urls,
    "See https://example.org/a".as_bytes(),
    "https://example.org/a".as_bytes()
);
vector!(
    extract_ip_addresses,
    "Host 192.0.2.1".as_bytes(),
    "192.0.2.1".as_bytes()
);
vector!(
    extract_mac_addresses,
    "id 00:11:22:33:44:55".as_bytes(),
    "00:11:22:33:44:55".as_bytes()
);
vector!(
    from_unix_timestamp,
    "0".as_bytes(),
    "1970-01-01T00:00:00Z".as_bytes()
);
vector!(
    to_unix_timestamp,
    "1970-01-01T08:00:00+08:00".as_bytes(),
    "0".as_bytes()
);
vector!(
    unix_timestamp_to_windows_filetime,
    "0".as_bytes(),
    "116444736000000000".as_bytes()
);
vector!(
    windows_filetime_to_unix_timestamp,
    "116444736000000000".as_bytes(),
    "0".as_bytes()
);
vector!(
    raw_deflate,
    "hello".as_bytes(),
    &hex::decode("cb48cdc9c90700").unwrap()
);
vector!(
    raw_inflate,
    &hex::decode("cb48cdc9c90700").unwrap(),
    "hello".as_bytes()
);
vector!(
    detect_file_type,
    "%PDF-1.7".as_bytes(),
    "application/pdf".as_bytes()
);
vector!(entropy, "ab".as_bytes(), "1.000000".as_bytes());
vector!(
    frequency_distribution,
    "aba".as_bytes(),
    "{\"61\":2,\"62\":1}".as_bytes()
);
vector!(byte_length, "你好".as_bytes(), "6".as_bytes());
vector!(json_pointer, "{\"a\":1}".as_bytes(), "{\"a\":1}".as_bytes());
vector!(
    json_to_jsonl,
    "[1,{\"x\":2}]".as_bytes(),
    "1\n{\"x\":2}".as_bytes()
);
vector!(
    jsonl_to_json,
    "1\n{\"x\":2}".as_bytes(),
    "[1,{\"x\":2}]".as_bytes()
);
vector!(
    inspect_bytes,
    "abc".as_bytes(),
    "{\"bytes\":3,\"mime\":\"text/plain\",\"utf8\":true,\"lines\":1,\"entropy\":1.584963}"
        .as_bytes()
);

fn configured(name: &str, args: Value, input: &[u8]) -> chef::engine::Result<Vec<u8>> {
    let raw = json!([{"op":name,"args":args}]);
    Ok(Plan::compile(&recipe(&raw)?, 1)?
        .execute(input.to_vec(), DEFAULT_BYTES)?
        .0)
}
#[test]
fn rejects_malformed_formats() {
    for (op, bad) in [
        ("from_binary", "0000000"),
        ("from_octal", "400"),
        ("from_decimal", "256"),
        ("from_charcode", "d800"),
        ("from_base45", ":::"),
        ("from_base45", "A"),
        ("from_base", "g"),
        ("to_base", "12.5"),
        ("from_unix_timestamp", "999999999999999999"),
        ("to_unix_timestamp", "2024-02-30"),
        ("windows_filetime_to_unix_timestamp", "-1"),
        ("json_to_jsonl", "{}"),
        ("jsonl_to_json", "{}\nx"),
        ("json_pointer", "x"),
        ("unescape_string", "bare"),
        ("unescape_unicode_characters", r"\ud800"),
    ] {
        malformed(op, bad.as_bytes());
    }
    malformed("raw_inflate", b"");
    malformed("raw_inflate", &[0xcb, 0x48]);
    malformed("swap_endianness", b"abc");
    for (op, args) in [
        ("regular_expression", json!(["["])),
        ("filter", json!(["("])),
        ("to_base", json!([37])),
        ("swap_endianness", json!([0])),
        ("json_pointer", json!(["bad"])),
        ("find_replace", json!(["", "x"])),
    ] {
        let raw = json!([{"op":op,"args":args}]);
        assert_eq!(
            Plan::compile(&recipe(&raw).unwrap(), 1).err().unwrap()["code"],
            "INVALID_ARGUMENT",
            "{op}"
        );
    }
}
#[test]
fn settings_and_extractors() {
    assert_eq!(
        configured("regular_expression", json!([r"[a-z]+", true]), b"AB 12 cd").unwrap(),
        b"AB\ncd"
    );
    assert_eq!(
        configured(
            "json_pointer",
            json!(["/a~1b/0/~0"]),
            br#"{"a/b":[{"~":42}]}"#
        )
        .unwrap(),
        b"42"
    );
    assert_eq!(
        configured("from_unix_timestamp", json!(["Milliseconds"]), b"-1").unwrap(),
        b"1969-12-31T23:59:59.999Z"
    );
    assert_eq!(
        run(
            "extract_ip_addresses",
            b"256.0.0.1 [2001:db8::1]:443 192.0.2.5:8080"
        ),
        b"2001:db8::1\n192.0.2.5"
    );
    assert_eq!(run("detect_file_type", b"\x89PNG\r\n\x1a\n"), b"image/png");
    assert_eq!(run("detect_file_type", br#"{"x":1}"#), b"application/json");
    assert_eq!(run("strings", b"\0abc\0abcd\xffhello"), b"abcd\nhello");
    assert_eq!(run("from_base45", b"%69 VD92EX0"), b"Hello!!");
    assert_eq!(run("to_base45", b"base-45"), b"UJCLQE7W581");
    assert_eq!(run("remove_null_bytes", b"a\0b"), b"ab");
    assert_eq!(run("remove_line_numbers", b"2024 events"), b"2024 events");
    assert_eq!(configured("head", json!([1]), b"a\nb").unwrap(), b"a");
    assert_eq!(configured("tail", json!([1]), b"a\nb").unwrap(), b"b");
    assert_eq!(configured("take_bytes", json!([2]), b"abc").unwrap(), b"ab");
    assert_eq!(configured("drop_bytes", json!([2]), b"abc").unwrap(), b"c");
}
proptest! {
 #[test]
 fn numeric_and_raw_roundtrips(data in prop::collection::vec(any::<u8>(),0..256), n in any::<i64>(),radix in 2u8..=36){
    for (enc,dec) in [("to_binary","from_binary"),("to_octal","from_octal"),("to_decimal","from_decimal"),("to_base45","from_base45"),("raw_deflate","raw_inflate")]{
        prop_assert_eq!(run(dec,&run(enc,&data)),&data[..],"{}",enc);
    }
    let number=n.to_string();
    let converted=configured("to_base",json!([radix]),number.as_bytes()).unwrap();
    prop_assert_eq!(configured("from_base",json!([radix]),&converted).unwrap(),number.as_bytes());
    let even=&data[..data.len()/2*2];
    prop_assert_eq!(run("swap_endianness",&run("swap_endianness",even)),even);
    prop_assert_eq!([run("take_bytes",&data),run("drop_bytes",&data)].concat(),data.clone());
    prop_assert!(!run("remove_null_bytes",&data).contains(&0));
 }
 #[test]
 fn unicode_transform_properties(s in any::<String>()){
    for (enc,dec) in [("to_charcode","from_charcode"),("escape_string","unescape_string"),("escape_unicode_characters","unescape_unicode_characters"),("to_html_entity","from_html_entity"),("add_line_numbers","remove_line_numbers")]{
        prop_assert_eq!(run(dec,&run(enc,s.as_bytes())),s.as_bytes(),"{}",enc);
    }
    for op in ["normalise_unicode","remove_whitespace","sort","unique","head","tail","filter"]{
        let out=run(op,s.as_bytes());
        prop_assert_eq!(run(op,&out),out,"{}",op);
    }
    let expected=s.replace(' ',"_");
    prop_assert_eq!(run("find_replace",s.as_bytes()),expected.as_bytes());
    prop_assert_eq!(run("count_occurrences",s.as_bytes()),s.matches(' ').count().to_string().as_bytes().to_vec());
 }
 #[test]
 fn dates_and_records(ts in -2208988800i64..4102444800,records in prop::collection::vec(any::<i32>(),0..20)){
    let text=ts.to_string();
    for (enc,dec) in [("from_unix_timestamp","to_unix_timestamp"),("unix_timestamp_to_windows_filetime","windows_filetime_to_unix_timestamp")]{
        prop_assert_eq!(run(dec,&run(enc,text.as_bytes())),text.as_bytes());
    }
    let json=serde_json::to_vec(&records).unwrap();
    prop_assert_eq!(run("json_pointer",&json),json.clone());
    prop_assert_eq!(run("jsonl_to_json",&run("json_to_jsonl",&json)),json);
 }
 #[test]
 fn analysis_properties(data in prop::collection::vec(any::<u8>(),0..200)){
    let info:Value=serde_json::from_slice(&run("inspect_bytes",&data)).unwrap();
    prop_assert_eq!(info["bytes"].as_u64().unwrap(),data.len() as u64);
    prop_assert_eq!(run("byte_length",&data),data.len().to_string().into_bytes());
    prop_assert_eq!(run("detect_file_type",&data),info["mime"].as_str().unwrap().as_bytes());
    let freq:Value=serde_json::from_slice(&run("frequency_distribution",&data)).unwrap();
    prop_assert_eq!(freq.as_object().unwrap().values().map(|x|x.as_u64().unwrap()).sum::<u64>(),data.len() as u64);
    let entropy=String::from_utf8(run("entropy",&data)).unwrap().parse::<f64>().unwrap();
    prop_assert!((0.0..=8.0).contains(&entropy));
 }
 #[test]
 fn extract_properties(x in 0u8..255,word in "[a-z]{4,20}"){
    let lower=word.as_bytes();
    prop_assert_eq!(run("swap_case",&run("swap_case",lower)),lower);
    prop_assert_eq!(run("strings",lower),lower);
    for (op,s) in [("regular_expression",x.to_string()),("extract_ip_addresses",format!("192.0.2.{x}")),("extract_email_addresses",format!("{word}@example.net")),("extract_mac_addresses",format!("ab:cd:00:11:22:{x:02x}")),("extract_urls",format!("https://example.org/{word}"))]{
        prop_assert_eq!(run(op,format!("start {s} end").as_bytes()),s.as_bytes(),"{}",op);
    }
 }
}

#[test]
fn preserve_record_precision_and_line_terminators() {
    let n = "123456789012345678901234567890";
    assert_eq!(
        configured(
            "json_pointer",
            json!(["/x/0"]),
            format!(r#"{{"x":[{n}]}}"#).as_bytes()
        )
        .unwrap(),
        n.as_bytes()
    );
    let records = format!(r#"[{n},{{"a":1,"a":2}}]"#);
    assert_eq!(
        run("jsonl_to_json", &run("json_to_jsonl", records.as_bytes())),
        records.as_bytes()
    );
    assert_eq!(
        configured("tail", json!([1]), b"a\r\nb\r\n").unwrap(),
        b"b\r\n"
    );
    assert_eq!(
        configured("head", json!([1]), b"a\r\nb\r\n").unwrap(),
        b"a\r\n"
    );
}
vector!(fork, "abc".as_bytes(), "abc".as_bytes());
vector!(subsection, "abc".as_bytes(), "abc".as_bytes());
vector!(merge, "abc".as_bytes(), "abc".as_bytes());
vector!(register, "abc".as_bytes(), "abc".as_bytes());
vector!(label, "abc".as_bytes(), "abc".as_bytes());
vector!(jump, "abc".as_bytes(), "abc".as_bytes());
vector!(conditional_jump, "abc".as_bytes(), "abc".as_bytes());
vector!(r#return, "abc".as_bytes(), "abc".as_bytes());
vector!(comment, "abc".as_bytes(), "abc".as_bytes());
vector!(magic, "4869".as_bytes(), "Hi".as_bytes());
vector!(yaml_to_json, "a: 1\n".as_bytes(), "{\"a\":1}".as_bytes());
vector!(json_to_yaml, "{\"a\":1}".as_bytes(), "a: 1\n".as_bytes());
vector!(
    to_messagepack,
    "{\"a\":1}".as_bytes(),
    &[0x81, 0xa1, 0x61, 0x01]
);
vector!(
    from_messagepack,
    &[0x81, 0xa1, 0x61, 0x01],
    "{\"a\":1}".as_bytes()
);
vector!(
    cbor_encode,
    "{\"a\":1}".as_bytes(),
    &[0xa1, 0x61, 0x61, 0x01]
);
vector!(
    cbor_decode,
    &[0xa1, 0x61, 0x61, 0x01],
    "{\"a\":1}".as_bytes()
);
vector!(
    xml_beautify,
    "<a><b/></a>".as_bytes(),
    "<a>\n  <b/>\n</a>".as_bytes()
);
vector!(
    xml_minify,
    "<a>\n  <b/>\n</a>".as_bytes(),
    "<a><b/></a>".as_bytes()
);
vector!(
    json_to_tsv,
    "[[\"a\",\"b\"]]".as_bytes(),
    "a\tb\n".as_bytes()
);
vector!(
    tsv_to_json,
    "a\tb\n".as_bytes(),
    "[[\"a\",\"b\"]]".as_bytes()
);
vector!(to_modhex, "AB".as_bytes(), "fbfd".as_bytes());
vector!(from_modhex, "fbfd".as_bytes(), "AB".as_bytes());
vector!(to_cobs, &[0x11, 0x00, 0x22], &[0x02, 0x11, 0x02, 0x22]);
vector!(from_cobs, &[0x02, 0x11, 0x02, 0x22], &[0x11, 0x00, 0x22]);
vector!(to_bcd, "1234".as_bytes(), &[0x12, 0x34]);
vector!(from_bcd, &[0x12, 0x34], "1234".as_bytes());
vector!(
    to_base58,
    "Hello World".as_bytes(),
    "JxF12TrwUP45BMd".as_bytes()
);
vector!(
    from_base58,
    "JxF12TrwUP45BMd".as_bytes(),
    "Hello World".as_bytes()
);
vector!(split, "a,b".as_bytes(), "a\nb".as_bytes());
vector!(wrap, "abc".as_bytes(), "abc".as_bytes());
vector!(
    remove_ansi_escape_codes,
    "\x1b[31mred\x1b[0m".as_bytes(),
    "red".as_bytes()
);
vector!(
    to_snake_case,
    "Hello World".as_bytes(),
    "hello_world".as_bytes()
);
vector!(
    to_camel_case,
    "Hello World".as_bytes(),
    "helloWorld".as_bytes()
);
vector!(
    to_kebab_case,
    "Hello World".as_bytes(),
    "hello-world".as_bytes()
);
vector!(alternating_caps, "hello".as_bytes(), "HeLlO".as_bytes());
vector!(
    levenshtein_distance,
    "kitten\nsitting".as_bytes(),
    "3".as_bytes()
);
vector!(hamming_distance, "A\nB".as_bytes(), "2".as_bytes());
vector!(chi_square, "aa".as_bytes(), "510.000000".as_bytes());
vector!(
    analyse_uuid,
    "550e8400-e29b-41d4-a716-446655440000".as_bytes(),
    "{\"version\":4,\"variant\":\"RFC 4122\"}".as_bytes()
);
vector!(
    scan_for_embedded_files,
    "abc%PDF-1.4".as_bytes(),
    "[{\"offset\":3,\"mime\":\"application/pdf\"}]".as_bytes()
);
vector!(
    line_statistics,
    "a\nbb".as_bytes(),
    "{\"lines\":2,\"words\":2,\"characters\":4,\"longest\":2}".as_bytes()
);
#[test]
fn malformed_file_formats_and_parameters() {
    for (name, input) in [
        ("yaml_to_json", "[1"),
        ("json_to_yaml", "{"),
        ("xml_minify", "<a>"),
        ("xml_beautify", "<a></b>"),
        ("from_cobs", "\0"),
        ("from_modhex", "cz"),
        ("to_bcd", "a"),
        ("from_base58", "0"),
        ("from_messagepack", "ab"),
        ("cbor_decode", "abc"),
        ("analyse_uuid", "no"),
        ("hamming_distance", "a\nab"),
        ("tsv_to_json", "a\tb\nc"),
        ("json_to_tsv", "{}"),
    ] {
        malformed(name, input.as_bytes())
    }
    malformed("from_bcd", &[0xff]);
    for (name, args) in [
        ("subsection", json!(["["])),
        ("conditional_jump", json!(["("])),
        ("register", json!(["["])),
        ("wrap", json!([0])),
        ("xml_beautify", json!([50])),
        ("magic", json!([42])),
        ("to_binary", json!(["Space", 0])),
    ] {
        assert_eq!(
            configured(name, args, b"x").unwrap_err()["code"],
            "INVALID_ARGUMENT",
            "{name}"
        )
    }
    assert_eq!(
        configured("to_binary", json!(["Comma", 8]), b"AB").unwrap(),
        b"01000001,01000010"
    );
    assert_eq!(
        configured("from_binary", json!(["Comma", 8]), b"01000001,01000010").unwrap(),
        b"AB"
    );
    assert_eq!(
        configured("to_decimal", json!(["Colon"]), b"AB").unwrap(),
        b"65:66"
    );
    assert_eq!(
        configured("from_octal", json!(["Comma"]), b"101,102").unwrap(),
        b"AB"
    );
    assert_eq!(
        configured("yaml_to_json", json!([true]), b"a: 1").unwrap(),
        b"{\n  \"a\": 1\n}"
    );
    assert_eq!(
        configured("levenshtein_distance", json!(["sitting"]), b"kitten").unwrap(),
        b"3"
    );
}
proptest! {
 #[test]
 fn format_properties(bytes in prop::collection::vec(any::<u8>(),0..90),n in 0..999999u32,word in "[a-z]{1,16}"){
  for fmt in ["Single integer","FIDO"]{
    let digits=configured("to_base10",json!([fmt]),&bytes).unwrap();
    prop_assert_eq!(configured("from_base10",json!([fmt,false]),&digits).unwrap(),bytes.clone());
  }
 for (enc,dec) in [("to_modhex","from_modhex"),("to_cobs","from_cobs"),("to_base58","from_base58")]{prop_assert_eq!(run(dec,&run(enc,&bytes)),bytes.clone());}
 let digits=format!("{n:06}");
 prop_assert_eq!(run("from_bcd",&run("to_bcd",digits.as_bytes())),digits.as_bytes());
 let obj=json!({"n":n,"s":word});
 for (enc,dec) in [("json_to_yaml","yaml_to_json"),("to_messagepack","from_messagepack"),("cbor_encode","cbor_decode")]{
 prop_assert_eq!(serde_json::from_slice::<Value>(&run(dec,&run(enc,obj.to_string().as_bytes()))).unwrap(),obj.clone());}
 let table=json!([[word,"a\tb"]]).to_string();
 prop_assert_eq!(run("tsv_to_json",&run("json_to_tsv",table.as_bytes())),table.as_bytes());
 let xml=format!("<r><a>{word}</a></r>");
 prop_assert_eq!(run("xml_minify",&run("xml_beautify",xml.as_bytes())),xml.as_bytes());
 }
 #[test]
 fn flow_and_analysis_properties(word in "[g-z]{2,18}",n in 0..255u8){
 let b=word.as_bytes();
 for name in ["fork","merge","subsection","comment","label","jump","conditional_jump","register","return","magic","split","wrap","remove_ansi_escape_codes","to_snake_case","to_kebab_case","to_camel_case"]{prop_assert_eq!(run(name,b),b,"{}",name);}
 prop_assert_eq!(run("alternating_caps",b).len(),b.len());
 for name in ["levenshtein_distance","hamming_distance"]{prop_assert_eq!(run(name,format!("{word}\n{word}").as_bytes()),b"0");}
 prop_assert_eq!(run("chi_square",&[n]),b"255.000000");
 prop_assert_eq!(run("scan_for_embedded_files",b),b"[]");
 let uuid=format!("550e8400-e29b-41d4-a716-4466554400{n:02x}");
 prop_assert_eq!(serde_json::from_slice::<Value>(&run("analyse_uuid",uuid.as_bytes())).unwrap()["version"].clone(),4);
 prop_assert_eq!(serde_json::from_slice::<Value>(&run("line_statistics",b)).unwrap()["longest"].clone(),b.len());
 }
}

vector!(to_base10, b"abc", b"06513249");
vector!(from_base10, b"06513249", b"abc");
#[test]
fn base10_boundaries() {
    assert_eq!(
        configured(
            "to_base10",
            json!(["FIDO"]),
            &[255, 255, 255, 255, 255, 255, 255, 0]
        )
        .unwrap(),
        b"72057594037927935000"
    );
    malformed("from_base10", b"999");
    malformed("from_base10", b"01");
    assert_eq!(
        configured("from_base10", json!(["Single integer", false]), b"0-01").unwrap_err()["code"],
        "INVALID_INPUT"
    );
}
vector!(sum, "1 2 3".as_bytes(), "6".as_bytes());
vector!(subtract, "8 2 1".as_bytes(), "5".as_bytes());
vector!(multiply, "2 3 4".as_bytes(), "24".as_bytes());
vector!(divide, "12 2 3".as_bytes(), "2".as_bytes());
vector!(mean, "1 2 3".as_bytes(), "2".as_bytes());
vector!(median, "1 9 2 4".as_bytes(), "3".as_bytes());
vector!(
    standard_deviation,
    "2 4 4 4 5 5 7 9".as_bytes(),
    "2".as_bytes()
);
vector!(set_union, "a,b\n\nb,c".as_bytes(), "a,b,c".as_bytes());
vector!(set_intersection, "a,b\n\nb,c".as_bytes(), "b".as_bytes());
vector!(set_difference, "a,b\n\nb,c".as_bytes(), "a".as_bytes());
vector!(
    symmetric_difference,
    "a,b\n\nb,c".as_bytes(),
    "a,c".as_bytes()
);
vector!(convert_distance, "1".as_bytes(), "1".as_bytes());
vector!(convert_area, "1".as_bytes(), "1".as_bytes());
vector!(convert_mass, "1".as_bytes(), "1".as_bytes());
vector!(convert_speed, "1".as_bytes(), "1".as_bytes());
vector!(convert_data_units, "1".as_bytes(), "1".as_bytes());
vector!(
    to_hexdump,
    "Hi".as_bytes(),
    "00000000  48 69                                            |Hi|".as_bytes()
);
vector!(
    from_hexdump,
    "00000000  48 69  |Hi|".as_bytes(),
    "Hi".as_bytes()
);
vector!(to_quoted_printable, "a=b".as_bytes(), "a=3Db".as_bytes());
vector!(from_quoted_printable, "a=3Db".as_bytes(), "a=b".as_bytes());
vector!(take_nth_bytes, "abcdef".as_bytes(), "ae".as_bytes());
vector!(drop_nth_bytes, "abcdef".as_bytes(), "bcdf".as_bytes());
vector!(pad_lines, "ab\nc".as_bytes(), "   ab\n    c".as_bytes());
vector!(
    extract_dates,
    "Date 2024-02-29".as_bytes(),
    "2024-02-29".as_bytes()
);
vector!(
    extract_domains,
    "Visit https://example.org/".as_bytes(),
    "example.org".as_bytes()
);
vector!(
    parse_objectid_timestamp,
    "000000000000000000000000".as_bytes(),
    "1970-01-01T00:00:00Z".as_bytes()
);
vector!(
    parse_unix_file_permissions,
    "0755".as_bytes(),
    "rwxr-xr-x".as_bytes()
);
vector!(
    parse_colour_code,
    "#ff00aa".as_bytes(),
    "{\"red\":255,\"green\":0,\"blue\":170}".as_bytes()
);
vector!(bit_shift_left, "A".as_bytes(), &[0x82]);
vector!(bit_shift_right, "B".as_bytes(), "!".as_bytes());
vector!(rotate_left, "A".as_bytes(), &[0x82]);
vector!(rotate_right, "A".as_bytes(), &[0xa0]);
#[test]
fn invalid_measures_and_byte_formats() {
    for (n, s) in [
        ("divide", "1 0"),
        ("sum", "hello"),
        ("mean", "NaN"),
        ("median", ""),
        ("multiply", "1e308 1e308"),
        ("parse_colour_code", "#ggg"),
        ("parse_objectid_timestamp", "00"),
        ("parse_unix_file_permissions", "888"),
        ("from_hexdump", "00000000  ff zz"),
        ("from_quoted_printable", "=ff="),
        ("convert_mass", "n/a"),
    ] {
        malformed(n, s.as_bytes())
    }
    for (n, args) in [
        ("to_hexdump", json!([0])),
        ("pad_lines", json!(["Start", 2, ""])),
        ("take_nth_bytes", json!([0])),
        ("drop_nth_bytes", json!([0])),
        ("convert_distance", json!(["m", "lb"])),
        ("rotate_left", json!([9])),
    ] {
        assert_eq!(
            configured(n, args, b"x").unwrap_err()["code"],
            "INVALID_ARGUMENT",
            "{n}"
        )
    }
    assert_eq!(
        configured("sum", json!(["Comma"]), b"0x0a,8,.5").unwrap(),
        b"18.5"
    );
    assert_eq!(
        configured("set_union", json!([";", "|"]), b"a|b;b|z").unwrap(),
        b"a|b|z"
    );
    assert_eq!(
        configured("take_nth_bytes", json!([2, 1, true]), b"abc\n123").unwrap(),
        b"b\n2"
    );
    assert_eq!(
        configured("pad_lines", json!(["End", 4, "."]), "你".as_bytes()).unwrap(),
        "你...".as_bytes()
    );
    assert_eq!(
        run("extract_dates", b"2023-02-29 2024-02-29"),
        b"2024-02-29"
    );
    assert_eq!(
        run("from_quoted_printable", b"Hi=\r\nthere=21"),
        b"Hithere!"
    );
    assert_eq!(run("parse_unix_file_permissions", b"4755"), b"rwsr-xr-x");
    for (op, from, to, out) in [
        ("convert_mass", "kg", "g", "1000"),
        ("convert_speed", "m/s", "km/h", "3.6"),
        ("convert_area", "ha", "m2", "10000"),
        ("convert_distance", "km", "m", "1000"),
        ("convert_data_units", "MiB", "KiB", "1024"),
    ] {
        assert_eq!(
            configured(op, json!([from, to]), b"1").unwrap(),
            out.as_bytes()
        );
    }
}
proptest! {
 #[test]
 fn more_conversions(bytes in prop::collection::vec(any::<u8>(),0..320),n in 1u16..9999,word in "[a-z]{1,15}"){
 for (enc,dec) in [("to_hexdump","from_hexdump"),("to_quoted_printable","from_quoted_printable"),("rotate_left","rotate_right")]{
 prop_assert_eq!(run(dec,&run(enc,&bytes)),bytes.clone());}
 for op in ["bit_shift_left","bit_shift_right"]{prop_assert_eq!(run(op,&bytes),bytes.iter().map(|b|if op=="bit_shift_left"{b<<1}else{b>>1}).collect::<Vec<_>>())}
 let (take,drop):(Vec<_>,Vec<_>)=(0..bytes.len()).partition(|i|i%4==0);
 for (op,idx) in [("take_nth_bytes",take),("drop_nth_bytes",drop)]{prop_assert_eq!(run(op,&bytes),idx.iter().map(|&i|bytes[i]).collect::<Vec<_>>())}
 let s=n.to_string();for op in ["convert_mass","convert_speed","convert_data_units","convert_area","convert_distance","mean","median","multiply","sum"]{prop_assert_eq!(run(op,s.as_bytes()),s.as_bytes());}
 let pair=format!("{n} {n}");
 for op in ["subtract","standard_deviation"]{prop_assert_eq!(run(op,pair.as_bytes()),b"0");}
 prop_assert_eq!(run("divide",pair.as_bytes()),b"1");
 let pair=format!("{word}\n\n{word}");
 for op in ["set_union","set_intersection"]{prop_assert_eq!(run(op,pair.as_bytes()),word.as_bytes());}
 for op in ["set_difference","symmetric_difference"]{prop_assert!(run(op,pair.as_bytes()).is_empty());}
 let pad=run("pad_lines",word.as_bytes());prop_assert_eq!(run("pad_lines",&pad),pad);
 let domain=format!("{word}.org");prop_assert_eq!(run("extract_domains",domain.as_bytes()),domain.as_bytes());
 let date=format!("2025-01-{:02}",n%28+1);prop_assert_eq!(run("extract_dates",date.as_bytes()),date.as_bytes());
 let ts=run("parse_objectid_timestamp",format!("{n:024x}").as_bytes());prop_assert_eq!(run("to_unix_timestamp",&ts),b"0");
 prop_assert_eq!(run("parse_unix_file_permissions",format!("{:03o}",n%512).as_bytes()).len(),9);
 prop_assert_eq!(serde_json::from_slice::<Value>(&run("parse_colour_code",format!("#{n:06x}").as_bytes())).unwrap()["blue"].as_u64(),Some((n%256)as u64));
 }
}
vector!(to_base62, "A".as_bytes(), "13".as_bytes());
vector!(from_base62, "13".as_bytes(), "A".as_bytes());
vector!(to_base85, "hello".as_bytes(), "BOu!rDZ".as_bytes());
vector!(from_base85, "BOu!rDZ".as_bytes(), "hello".as_bytes());
vector!(to_float, &[0x3f, 0xc0, 0x00, 0x00], "1.5".as_bytes());
vector!(from_float, "1.5".as_bytes(), &[0x3f, 0xc0, 0x00, 0x00]);
vector!(varint_encode, "300".as_bytes(), &[0xac, 0x02]);
vector!(varint_decode, &[0xac, 0x02], "300".as_bytes());
vector!(to_punycode, "bücher".as_bytes(), "bcher-kva".as_bytes());
vector!(from_punycode, "bcher-kva".as_bytes(), "bücher".as_bytes());
vector!(encode_text, "你好".as_bytes(), "你好".as_bytes());
vector!(decode_text, "hello".as_bytes(), "hello".as_bytes());
vector!(to_braille, "ABC".as_bytes(), "⠁⠃⠉".as_bytes());
vector!(from_braille, "⠁⠃⠉".as_bytes(), "ABC".as_bytes());
vector!(to_hex_content, "A\nB".as_bytes(), "A|0a|B".as_bytes());
vector!(from_hex_content, "A|0a|B".as_bytes(), "A\nB".as_bytes());
vector!(remove_diacritics, "café".as_bytes(), "cafe".as_bytes());
vector!(
    convert_to_nato_alphabet,
    "AB".as_bytes(),
    "Alfa Bravo ".as_bytes()
);
vector!(convert_leet_speak, "test".as_bytes(), "7357".as_bytes());
vector!(
    escape_smart_characters,
    "“Hi”—ok".as_bytes(),
    "\"Hi\"-ok".as_bytes()
);
vector!(cartesian_product, "a\n\n1".as_bytes(), "(a,1)".as_bytes());
vector!(power_set, "a".as_bytes(), "a\n".as_bytes());
vector!(strip_html_tags, "<b>Hi</b>".as_bytes(), "Hi".as_bytes());
vector!(
    html_to_text,
    "<p>Hi &amp; bye</p>".as_bytes(),
    "Hi & bye".as_bytes()
);
vector!(
    to_case_insensitive_regex,
    "aB".as_bytes(),
    "[aA][bB]".as_bytes()
);
vector!(
    from_case_insensitive_regex,
    "[aA][bB]".as_bytes(),
    "ab".as_bytes()
);
vector!(
    expand_alphabet_range,
    "a-c0-2".as_bytes(),
    "abc012".as_bytes()
);
vector!(
    get_all_casings,
    "ab".as_bytes(),
    "ab\nAb\naB\nAB\n".as_bytes()
);
vector!(unicode_text_format, "Hi".as_bytes(), "Hi".as_bytes());
vector!(
    parse_datetime,
    "01/01/1970 00:00:00".as_bytes(),
    "1970-01-01T00:00:00Z".as_bytes()
);
vector!(
    translate_datetime_format,
    "01/01/1970 00:00:00".as_bytes(),
    "1970-01-01 00:00:00".as_bytes()
);
vector!(
    datetime_delta,
    "01/01/1970 00:00:00".as_bytes(),
    "01/01/1970 00:00:00".as_bytes()
);
vector!(haversine_distance, "0,0,0,0".as_bytes(), "0".as_bytes());
const ARCHIVES: [(&str, &str, &[u8]); 5] = [
    ("bzip2_compress", "bzip2_decompress", b"BZh9"),
    ("lz4_compress", "lz4_decompress", b"\x04\x22\x4d\x18"),
    ("lzma_compress", "lzma_decompress", b"\x5d"),
    ("zip", "unzip", b"PK\x03\x04"),
    ("tar", "untar", b"file.txt"),
];
#[test]
fn archive_reference_samples_and_limits() {
    for (enc, dec, magic) in ARCHIVES {
        let sample = registry::lookup(dec).unwrap().metadata.example;
        let bytes = hex::decode(sample.input).unwrap();
        assert_eq!(run(dec, &bytes), b"hello", "{dec}");
        let packed = run(enc, b"hello");
        assert!(packed.starts_with(magic), "{enc}");
        assert_eq!(run(dec, &packed), b"hello", "{dec}");
        malformed(dec, b"broken");
        for (op, input, max) in [
            (enc, b"hello".as_slice(), packed.len()),
            (dec, &bytes[..], 5),
        ] {
            assert_eq!(plan(op).execute(input.to_vec(), max).unwrap().0.len(), max);
            assert_eq!(
                plan(op).execute(input.to_vec(), max - 1).unwrap_err()["code"],
                "LIMIT_EXCEEDED",
                "{op}"
            );
            assert_eq!(
                configured(op, json!([{}]), input).unwrap_err()["code"],
                "INVALID_ARGUMENT",
                "{op}"
            );
        }
    }
}
#[test]
fn conversion_parameters_and_failures() {
    for (op, s) in [
        ("from_base62", "!"),
        ("from_base85", "!"),
        ("from_base85", "uuuuu"),
        ("from_hex_content", "|fg|"),
        ("to_float", "ab"),
        ("from_float", "nan"),
        ("varint_encode", "-1"),
        ("parse_datetime", "31/02/2000 00:00:00"),
        ("haversine_distance", "91,0,0,0"),
        ("cartesian_product", "only"),
        ("expand_alphabet_range", "z-a"),
    ] {
        malformed(op, s.as_bytes())
    }
    malformed("varint_decode", &[128]);
    malformed("varint_decode", &[128, 0]);
    malformed("decode_text", &[255]);
    assert_eq!(
        configured("to_base85", json!(["!-u", true]), b"hello").unwrap(),
        b"<~BOu!rDZ~>"
    );
    assert_eq!(
        configured("to_punycode", json!([true]), "bücher.de".as_bytes()).unwrap(),
        b"xn--bcher-kva.de"
    );
    assert_eq!(
        configured("from_punycode", json!([true]), b"xn--bcher-kva.de").unwrap(),
        "bücher.de".as_bytes()
    );
    assert_eq!(
        configured("encode_text", json!(["UTF-16LE"]), "A你".as_bytes()).unwrap(),
        [65, 0, 0x60, 0x4f]
    );
    assert_eq!(
        configured("decode_text", json!(["Windows-1252"]), &[0x80]).unwrap(),
        "€".as_bytes()
    );
    assert_eq!(
        configured(
            "to_float",
            json!(["Little Endian", "Double (8 bytes)"]),
            &1.25f64.to_le_bytes()
        )
        .unwrap(),
        b"1.25"
    );
    assert_eq!(
        configured("to_hex_content", json!(["All chars", true]), b"AB").unwrap(),
        b"|41 42|"
    );
    assert_eq!(
        configured("expand_alphabet_range", json!([","]), b"a-c").unwrap(),
        b"a,b,c"
    );
    assert_eq!(
        configured("unicode_text_format", json!([true, false]), b"A").unwrap(),
        "A\u{332}".as_bytes()
    );
    assert_eq!(
        configured(
            "datetime_delta",
            json!(["Custom", "YYYY-MM-DD", "Add", 1]),
            b"2024-02-28"
        )
        .unwrap(),
        b"2024-02-29"
    );
    assert_eq!(
        configured(
            "translate_datetime_format",
            json!([
                "Custom",
                "YYYY-MM-DD HH:mm:ss",
                "+08:00",
                "YYYY-MM-DD HH:mm:ss",
                "UTC"
            ]),
            b"1970-01-01 08:00:00"
        )
        .unwrap(),
        b"1970-01-01 00:00:00"
    );
    assert_eq!(
        run("html_to_text", b"<p>safe</p><script>alert(1)</script>"),
        b"safe"
    );
    for (op, args) in [
        ("zip", json!(["../x"])),
        ("tar", json!(["../x"])),
        ("bzip2_compress", json!([0])),
        ("to_base62", json!(["xx"])),
        ("to_float", json!(["bad"])),
    ] {
        assert_eq!(
            configured(op, args, b"abc").unwrap_err()["code"],
            "INVALID_ARGUMENT",
            "{op}"
        )
    }
    assert_eq!(
        configured("get_all_casings", json!([]), b"abcdefghijklmnopqrstuvwxyz").unwrap_err()["code"],
        "LIMIT_EXCEEDED"
    );
}
proptest! {
 #![proptest_config(ProptestConfig::with_cases(12))]
 #[test]
 fn archive_round_trips(d in prop::collection::vec(any::<u8>(),0..4096)){
 for (enc,dec,_) in ARCHIVES{prop_assert_eq!(run(dec,&run(enc,&d)),d.clone(),"{}",enc)}
 }
}
proptest! {
 #[test]
 fn binary_and_language_properties(d in prop::collection::vec(any::<u8>(),0..85), n in any::<u64>(), word in "[a-z]{1,6}",f in -10000f32..10000f32){
 for (enc,dec) in [("to_base62","from_base62"),("to_base85","from_base85"),("to_hex_content","from_hex_content")]{
 prop_assert_eq!(run(dec,&run(enc,&d)),d.clone(),"{}",enc)}
 let num=n.to_string();prop_assert_eq!(run("varint_decode",&run("varint_encode",num.as_bytes())),num.as_bytes());
 prop_assert_eq!(run("from_float",&run("to_float",&f.to_be_bytes())),f.to_be_bytes());
 let s=format!("{word}你好");
 for (enc,dec) in [("encode_text","decode_text"),("to_punycode","from_punycode")]{prop_assert_eq!(run(dec,&run(enc,s.as_bytes())),s.as_bytes())}
 let w=word.as_bytes();
 prop_assert_eq!(run("from_braille",&run("to_braille",w)),word.to_ascii_uppercase().into_bytes());
 prop_assert_eq!(run("from_case_insensitive_regex",&run("to_case_insensitive_regex",w)),w);
 for n in ["escape_smart_characters","remove_diacritics","expand_alphabet_range","unicode_text_format"]{prop_assert_eq!(run(n,w),w)}
 for n in ["strip_html_tags","html_to_text"]{prop_assert_eq!(run(n,format!("<b>{word}</b>").as_bytes()),w)}
 prop_assert_eq!(run("get_all_casings",w).iter().filter(|&&b|b==10).count(),1usize<<w.len());
 prop_assert_eq!(run("convert_to_nato_alphabet",w).iter().filter(|&&b|b==32).count(),w.len());
 prop_assert_eq!(run("convert_leet_speak",w).len(),w.len());
 prop_assert_eq!(run("power_set",w),format!("{word}\n").into_bytes());
 prop_assert_eq!(run("cartesian_product",format!("{word}\n\nx").as_bytes()),format!("({word},x)").into_bytes());
 let day=n%28+1;let time=format!("{day:02}/03/2024 00:00:00");
 prop_assert_eq!(run("datetime_delta",time.as_bytes()),time.as_bytes());
 prop_assert_eq!(run("parse_datetime",time.as_bytes()),format!("2024-03-{day:02}T00:00:00Z").into_bytes());
 prop_assert_eq!(run("translate_datetime_format",time.as_bytes()),format!("2024-03-{day:02} 00:00:00").into_bytes());
 prop_assert_eq!(run("haversine_distance",format!("{day},1,{day},1").as_bytes()),b"0");
 }
}

#[test]
fn archive_and_calendar_preflight() {
    for (name, args) in [
        ("parse_datetime", json!(["Custom", "YY-BAD"])),
        (
            "translate_datetime_format",
            json!(["Custom", "YYYY-MM-DD", "UTC", ""]),
        ),
        ("datetime_delta", json!(["Custom", "INVALID"])),
        ("zip", json!(["file.txt", "x".repeat(65536)])),
    ] {
        let raw = json!([{"op":name,"args":args}]);
        assert_eq!(
            Plan::compile(&recipe(&raw).unwrap(), 1)
                .err()
                .map(|e| e["code"].clone()),
            Some(json!("INVALID_ARGUMENT")),
            "{name}"
        );
    }
}
#[test]
fn archive_truncation_and_empty_streams() {
    for (enc, dec, _) in ARCHIVES {
        let empty = run(enc, b"");
        assert_eq!(run(dec, &empty), b"", "{dec}");
        let compressed = run(enc, b"hello");
        let cut = if enc == "tar" {
            514
        } else {
            compressed.len() / 2
        };
        assert!(
            plan(dec)
                .execute(compressed[..cut].to_vec(), DEFAULT_BYTES)
                .is_err(),
            "{dec}"
        );
    }
}
vector!(
    md2,
    "abc".as_bytes(),
    "da853b0d3f88d99b30283a69e6ded6bb".as_bytes()
);
vector!(
    md4,
    "abc".as_bytes(),
    "a448017aaf21d8525fc10ae87aa6729d".as_bytes()
);
vector!(
    md5,
    "abc".as_bytes(),
    "900150983cd24fb0d6963f7d28e17f72".as_bytes()
);
vector!(
    sha1,
    "abc".as_bytes(),
    "a9993e364706816aba3e25717850c26c9cd0d89d".as_bytes()
);
vector!(sha2,"abc".as_bytes(),"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f".as_bytes());
vector!(sha3,"abc".as_bytes(),"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0".as_bytes());
vector!(
    sm3,
    "abc".as_bytes(),
    "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0".as_bytes()
);
vector!(keccak,"abc".as_bytes(),"18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96".as_bytes());
vector!(shake,"abc".as_bytes(),"483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4".as_bytes());
vector!(
    ripemd,
    "abc".as_bytes(),
    "de4c01b3054f8930a79d09ae738e92301e5a17085beffdc1b8d116713e74f82fa942d64cdbc4682d".as_bytes()
);
vector!(whirlpool,"abc".as_bytes(),"4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5".as_bytes());
vector!(blake2b,"abc".as_bytes(),"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923".as_bytes());
vector!(
    blake2s,
    "abc".as_bytes(),
    "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982".as_bytes()
);
vector!(
    blake3,
    "abc".as_bytes(),
    "6437b3ac38465133ffb63b75273a8db5".as_bytes()
);
vector!(
    adler32_checksum,
    "123456789".as_bytes(),
    "091e01de".as_bytes()
);
vector!(fletcher8_checksum, "123456789".as_bytes(), "0c".as_bytes());
vector!(
    fletcher16_checksum,
    "123456789".as_bytes(),
    "1ede".as_bytes()
);
vector!(
    fletcher32_checksum,
    "123456789".as_bytes(),
    "0a00d4d0".as_bytes()
);
vector!(
    fletcher64_checksum,
    "123456789".as_bytes(),
    "a09d9a976c6a6866".as_bytes()
);
vector!(crc_checksum, "123456789".as_bytes(), "cbf43926".as_bytes());
vector!(tcp_ip_checksum, "123456789".as_bytes(), "f62a".as_bytes());
vector!(xor_checksum, "123456789".as_bytes(), "3d04040c".as_bytes());
vector!(
    luhn_checksum,
    "123456789".as_bytes(),
    "Checksum: 7 Checkdigit: 7 Luhn Validated String: 1234567897".as_bytes()
);
vector!(to_morse_code, "SOS".as_bytes(), "... --- ...".as_bytes());
vector!(from_morse_code, "... --- ...".as_bytes(), "SOS".as_bytes());
vector!(
    pem_to_hex,
    "-----BEGIN DATA-----\nYWJj\n-----END DATA-----".as_bytes(),
    "616263".as_bytes()
);
vector!(
    hex_to_pem,
    "616263".as_bytes(),
    "-----BEGIN CERTIFICATE-----\r\nYWJj\r\n-----END CERTIFICATE-----\r\n".as_bytes()
);
vector!(
    object_identifier_to_hex,
    "1.2.840.113549".as_bytes(),
    "2a864886f70d".as_bytes()
);
vector!(
    hex_to_object_identifier,
    "2a864886f70d".as_bytes(),
    "1.2.840.113549".as_bytes()
);
vector!(
    parse_tlv,
    &[0x01, 0x02, 0x41, 0x42],
    "[{\"type\":\"01\",\"length\":2,\"value\":\"4142\"}]".as_bytes()
);
vector!(
    strip_http_headers,
    "HTTP/1.1 200 OK\r\nX: y\r\n\r\nHi".as_bytes(),
    "Hi".as_bytes()
);
vector!(
    dechunk_http_response,
    "2\r\nHi\r\n0\r\n\r\n".as_bytes(),
    "Hi".as_bytes()
);
vector!(parse_ipv4_header,"450000160000000040110000c0000201c63364024869".as_bytes(),"{\"source\":\"192.0.2.1\",\"destination\":\"198.51.100.2\",\"protocol\":17,\"ttl\":64,\"header_bytes\":20,\"total_bytes\":22,\"payload\":\"4869\"}".as_bytes());
vector!(
    strip_ipv4_header,
    &[
        0x45, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0x00, 0x02,
        0x01, 0xc6, 0x33, 0x64, 0x02, 0x48, 0x69
    ],
    "Hi".as_bytes()
);
vector!(parse_udp,"00351234000a00004869".as_bytes(),"{\"source_port\":53,\"destination_port\":4660,\"length\":10,\"checksum\":\"0000\",\"payload\":\"4869\"}".as_bytes());
vector!(
    strip_udp_header,
    &[0x00, 0x35, 0x12, 0x34, 0x00, 0x0a, 0x00, 0x00, 0x48, 0x69],
    "Hi".as_bytes()
);
vector!(parse_tcp,"00351234000000010000000250100010000000004869".as_bytes(),"{\"source_port\":53,\"destination_port\":4660,\"sequence\":1,\"acknowledgement\":2,\"header_bytes\":20,\"flags\":16,\"window\":16,\"payload\":\"4869\"}".as_bytes());
vector!(
    strip_tcp_header,
    &[
        0x00, 0x35, 0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x50, 0x10, 0x00,
        0x10, 0x00, 0x00, 0x00, 0x00, 0x48, 0x69
    ],
    "Hi".as_bytes()
);
vector!(parse_ethernet_frame,&[0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0x08,0x00,0x48,0x69],"{\"source\":\"66:77:88:99:aa:bb\",\"destination\":\"00:11:22:33:44:55\",\"ether_type\":\"0800\",\"payload\":\"4869\"}".as_bytes());
vector!(
    parse_tls_record,
    &[0x17, 0x03, 0x03, 0x00, 0x02, 0x48, 0x69],
    "[{\"type\":23,\"version\":\"0303\",\"length\":2,\"fragment\":\"4869\"}]".as_bytes()
);
vector!(
    parse_ipv6_address,
    "2001:db8::1".as_bytes(),
    "{\"compressed\":\"2001:db8::1\",\"expanded\":\"2001:0db8:0000:0000:0000:0000:0000:0001\"}"
        .as_bytes()
);
vector!(parse_uri,"https://example.org/a?q=1#x".as_bytes(),"{\"scheme\":\"https\",\"host\":\"example.org\",\"port\":null,\"path\":\"/a\",\"query\":\"q=1\",\"fragment\":\"x\"}".as_bytes());
vector!(format_mac_addresses,"aabbccddeeff".as_bytes(),"AABBCCDDEEFF\nAA-BB-CC-DD-EE-FF\nAA:BB:CC:DD:EE:FF\naabbccddeeff\naa-bb-cc-dd-ee-ff\naa:bb:cc:dd:ee:ff".as_bytes());
vector!(
    group_ip_addresses,
    "192.0.2.1\n192.0.2.3".as_bytes(),
    "{\"192.0.2.0/24\":[\"192.0.2.1\",\"192.0.2.3\"]}".as_bytes()
);
vector!(
    extract_file_paths,
    "path /tmp/note.txt".as_bytes(),
    "/tmp/note.txt".as_bytes()
);
vector!(
    css_selector,
    "<p>Hello</p>".as_bytes(),
    "<p>Hello</p>".as_bytes()
);
vector!(
    render_markdown,
    "**Hi**".as_bytes(),
    "<p><strong>Hi</strong></p>\n".as_bytes()
);
#[test]
fn supplemental_args_and_invalid_inputs() {
    assert_eq!(
        configured("sha2", json!(["256"]), b"abc").unwrap(),
        run("sha256", b"abc")
    );
    assert_eq!(
        configured("sha3", json!(["256"]), b"abc").unwrap(),
        run("sha3_256", b"abc")
    );
    assert_eq!(
        configured("shake", json!(["128", 256]), b"").unwrap(),
        b"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    assert_eq!(
        configured("blake2b", json!(["256"]), b"abc").unwrap(),
        b"bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );
    assert_eq!(
        configured("crc_checksum", json!(["CRC-32/ISCSI"]), b"123456789").unwrap(),
        b"e3069283"
    );
    assert_eq!(
        configured("xor_checksum", json!([1]), b"ABC").unwrap(),
        b"40"
    );
    assert_eq!(
        configured("parse_tlv", json!([1, 1, true]), &[2, 0x81, 1, 42]).unwrap(),
        br#"[{"type":"02","length":1,"value":"2a"}]"#
    );
    assert_eq!(
        configured(
            "css_selector",
            json!(["p.a"]),
            br#"<p class="a">Yes</p><p>No</p>"#
        )
        .unwrap(),
        br#"<p class="a">Yes</p>"#
    );
    assert_eq!(
        configured(
            "group_ip_addresses",
            json!(["Line", 16, true]),
            b"192.0.2.1\n192.0.3.2"
        )
        .unwrap(),
        b"192.0.0.0/16"
    );
    assert_eq!(run("strip_http_headers", b"no headers"), b"no headers");
    assert_eq!(
        run(
            "dechunk_http_response",
            b"1;x=3\r\na\r\n0\r\nFoo: ok\r\n\r\n"
        ),
        b"a"
    );
    for (name, s) in [
        ("parse_tlv", "ab"),
        ("dechunk_http_response", "7\r\nHi"),
        ("strip_udp_header", "a"),
        ("parse_udp", "00"),
        ("parse_tcp", "zz"),
        ("strip_tcp_header", "abc"),
        ("parse_ethernet_frame", "short"),
        ("parse_ipv4_header", "4500"),
        ("strip_ipv4_header", "bad"),
        ("parse_tls_record", "abc"),
        ("parse_ipv6_address", "127.0.0.1"),
        ("parse_uri", "relative"),
        ("format_mac_addresses", "a0"),
        ("group_ip_addresses", "1.2.3.999"),
        ("pem_to_hex", "no armor"),
        ("hex_to_pem", "z"),
        ("object_identifier_to_hex", "1.99.1"),
        ("hex_to_object_identifier", "80"),
        ("luhn_checksum", "abc"),
        ("from_morse_code", "---------"),
    ] {
        malformed(name, s.as_bytes())
    }
    for (n, args) in [
        ("sha2", json!(["42"])),
        ("shake", json!(["256", 7])),
        ("blake3", json!([0])),
        ("xor_checksum", json!([0])),
        ("luhn_checksum", json!([3])),
        ("parse_tlv", json!([10])),
        ("css_selector", json!(["["])),
        ("group_ip_addresses", json!(["Line", 33])),
        ("hex_to_pem", json!(["bad\nlabel"])),
    ] {
        let raw = json!([{"op":n,"args":args}]);
        assert_eq!(
            Plan::compile(&recipe(&raw).unwrap(), 1).err().unwrap()["code"],
            "INVALID_ARGUMENT",
            "{n}"
        )
    }
}
proptest! {
 #[test]
 fn additional_digest_properties(data in prop::collection::vec(any::<u8>(),0..96)){
 for op in ["md2","md4","md5","sha1","sha2","sha3","sm3","keccak","shake","ripemd","whirlpool","blake2b","blake2s","blake3"]{
 let lower=run(op,&data);
 let upper=Plan::compile(&[Step{disabled:false,name:op,args:Arguments::Named(r#"{"uppercase":true}"#)}],1).unwrap().execute(data.clone(),DEFAULT_BYTES).unwrap().0;
 prop_assert_eq!(lower.to_ascii_uppercase(),upper,"{}",op);
 }
 for (op,len) in [("adler32_checksum",8),("fletcher8_checksum",2),("fletcher16_checksum",4),("fletcher32_checksum",8),("fletcher64_checksum",16),("crc_checksum",8),("tcp_ip_checksum",4),("xor_checksum",8)]{
 let out=run(op,&data);prop_assert_eq!(out.len(),len);prop_assert!(out.iter().all(u8::is_ascii_hexdigit));}
 }
 #[test]
 fn structured_properties(n in 1u32..100000,word in "[A-Z]{1,10}",octet in 1u8..=250){
 let input=word.as_bytes();
 prop_assert_eq!(run("from_morse_code",&run("to_morse_code",input)),input);
 let oid=format!("2.{n}.1.0");prop_assert_eq!(run("hex_to_object_identifier",&run("object_identifier_to_hex",oid.as_bytes())),oid.as_bytes());
 let h=hex::encode(input);prop_assert_eq!(run("pem_to_hex",&run("hex_to_pem",h.as_bytes())),h.as_bytes());
 let luhn=String::from_utf8(run("luhn_checksum",n.to_string().as_bytes())).unwrap();
 let valid=run("luhn_checksum",luhn.split_whitespace().last().unwrap().as_bytes());
 prop_assert!(valid.starts_with(b"Checksum: 0 "));
 let mut tlv=vec![1,input.len() as u8];tlv.extend(input);
 prop_assert_eq!(serde_json::from_slice::<Value>(&run("parse_tlv",&tlv)).unwrap()[0]["value"].clone(),h);
 prop_assert_eq!(run("dechunk_http_response",format!("{:x}\r\n{word}\r\n0\r\n\r\n",input.len()).as_bytes()),input);
 prop_assert_eq!(run("strip_http_headers",format!("X: y\r\n\r\n{word}").as_bytes()),input);
 let addr=format!("192.0.2.{octet}");
 let groups:Value=serde_json::from_slice(&run("group_ip_addresses",addr.as_bytes())).unwrap();prop_assert_eq!(&groups["192.0.2.0/24"][0],&addr);
 prop_assert!(run("parse_ipv6_address",format!("::{octet:x}").as_bytes()).starts_with(b"{"),"Expected an object");
 prop_assert_eq!(run("format_mac_addresses",format!("aabbccddee{octet:02x}").as_bytes()).split(|&c|c==10).count(),6);
 prop_assert_eq!(serde_json::from_slice::<Value>(&run("parse_uri",format!("https://example.org/{word}").as_bytes())).unwrap()["path"].clone(),format!("/{word}"));
 let path=format!("/tmp/{word}.txt");prop_assert_eq!(run("extract_file_paths",path.as_bytes()),path.as_bytes());
 let html=format!("<p>{word}</p>");prop_assert_eq!(run("css_selector",html.as_bytes()),html.as_bytes());
 prop_assert_eq!(run("render_markdown",input),format!("{html}\n").into_bytes());
 }
 #[test]
 fn local_frame_properties(body in prop::collection::vec(any::<u8>(),0..120)){
 for (parse,strip,header) in [("parse_ipv4_header","strip_ipv4_header",20),("parse_tcp","strip_tcp_header",20),("parse_udp","strip_udp_header",8),("parse_ethernet_frame","",14),("parse_tls_record","",5)]{
 let mut data=vec![0;header];data.extend(&body);let size=data.len()as u8;
 match parse{"parse_ipv4_header"=>{data[0]=0x45;data[3]=size},"parse_tcp"=>data[12]=0x50,"parse_udp"=>data[5]=size,"parse_tls_record"=>{data[0]=23;data[1]=3;data[2]=3;data[4]=size-5},_=>()}
 let parsed=if strip.is_empty(){run(parse,&data)}else{prop_assert_eq!(run(strip,&data),body.clone());configured(parse,json!(["Raw"]),&data).unwrap()};
 let v:Value=serde_json::from_slice(&parsed).unwrap();
 let s=if header==5{&v[0]["fragment"]}else{&v["payload"]};prop_assert_eq!(s.as_str().unwrap(),hex::encode(&body));}
 }
}
vector!(to_base92, b"Hello!!", b";K_$aOTo&");
vector!(from_base92, b"8y2", b"AB");
vector!(
    encode_netbios_name,
    b"The NetBIOS name",
    b"FEGIGFCAEOGFHEECEJEPFDCAGOGBGNGF"
);
vector!(
    decode_netbios_name,
    b"FEGIGFCAEOGFHEECEJEPFDCAGOGBGNGF",
    b"The NetBIOS name"
);
vector!(or, b"ABC", b"ABC");
vector!(and, b"ABC", b"\x00\x00\x00");
vector!(add, b"ABC", b"ABC");
vector!(sub, b"ABC", b"ABC");
vector!(xor, b"ABC", b"ABC");
vector!(not, b"ABC", b"\xbe\xbd\xbc");
vector!(r#mod, b"15\n4\n7", b"1 0 1");
vector!(rot13, b"Abc!", b"Nop!");
vector!(rot47, b"Hello", b"w6==@");
vector!(atbash_cipher, b"ABC", b"ZYX");
vector!(substitute, b"ABC", b"XYZ");
vector!(a1z26_cipher_encode, b"Test", b"20 5 19 20");
vector!(a1z26_cipher_decode, b"20 5 19 20", b"test");
vector!(change_ip_format, b"192.0.2.1", b"192.0.2.1");
vector!(
    defang_url,
    b"https://example.org",
    b"hxxps[://]example[.]org"
);
vector!(fang_url, b"hxxps[://]example[.]org", b"https://example.org");
vector!(defang_ip_addresses, b"192.0.2.1", b"192[.]0[.]2[.]1");
vector!(
    extract_hashes,
    b"a aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
);
vector!(murmurhash3, b"Hello World!", b"3691591037");
vector!(extract_rgba,b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x02\x00\x00\x00\x01\x08\x06\x00\x00\x00\xf4\x22\x7f\x8a\x00\x00\x00\x0e\x49\x44\x41\x54\x78\x9c\x63\xf8\xcf\xc0\xf0\x1f\x04\x01\x10\xf8\x03\xfd\x4e\x95\xc1\x6f\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82",b"255,0,0,255,0,255,0,255");
const PIXELS:&[u8]=b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a\x00\x00\x00\x0d\x49\x48\x44\x52\x00\x00\x00\x02\x00\x00\x00\x01\x08\x06\x00\x00\x00\xf4\x22\x7f\x8a\x00\x00\x00\x0e\x49\x44\x41\x54\x78\x9c\x63\xf8\xcf\xc0\xf0\x1f\x04\x01\x10\xf8\x03\xfd\x4e\x95\xc1\x6f\x00\x00\x00\x00\x49\x45\x4e\x44\xae\x42\x60\x82";
const RASTER: &[&str] = &[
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
];
#[test]
fn image_examples_and_failures() {
    for &n in RASTER {
        let input = match n {
            "generate_image" => b"ABC".to_vec(),
            "crop_image" => hex::decode("89504e470d0a1a0a0000000d494844520000000a0000000a08060000008d32cfbd0000000e49444154789c6360180583130000019a00011d8256a80000000049454e44ae426082").unwrap(),
            _ => PIXELS.to_vec(),
        };
        let bytes = run(n, &input);
        if n == "render_image" {
            assert!(bytes.starts_with(b"<img src='data:image/png;base64,"))
        } else if n == "convert_image_format" {
            assert!(bytes.starts_with(&[255, 216]))
        } else {
            assert!(bytes.starts_with(b"\x89PNG"), "{n}")
        }
        assert_eq!(
            plan(n).execute(input, bytes.len() - 1).unwrap_err()["code"],
            "LIMIT_EXCEEDED",
            "{n}"
        );
        if n != "generate_image" {
            malformed(n, b"bad")
        } else {
            malformed(n, b"")
        }
        assert!(configured(n, json!([{}]), PIXELS).is_err());
    }
}
#[test]
fn pixel_vectors() {
    let pixels = |name: &str, args| run("extract_rgba", &configured(name, args, PIXELS).unwrap());
    assert_eq!(pixels("flip_image", json!([])), b"0,255,0,255,255,0,0,255");
    assert_eq!(
        pixels("rotate_image", json!([90])),
        b"0,255,0,255,255,0,0,255"
    );
    assert_eq!(
        pixels("invert_image", json!([])),
        b"0,255,255,255,255,0,255,255"
    );
    assert_eq!(pixels("image_opacity", json!([0])), b"255,0,0,0,0,255,0,0");
    assert_eq!(pixels("crop_image", json!([1, 0, 1, 1])), b"0,255,0,255");
    assert_eq!(
        pixels("view_bit_plane", json!(["Red", 0])),
        b"0,0,0,255,255,255,255,255"
    );
    assert_eq!(
        pixels("resize_image", json!([2, 1])),
        run("extract_rgba", PIXELS)
    );
    for (n, args) in [
        ("resize_image", json!([0, 1])),
        ("cover_image", json!([65535, 65535])),
        ("image_opacity", json!([101])),
        ("rotate_image", json!([13])),
        ("view_bit_plane", json!(["Red", 8])),
    ] {
        assert!(configured(n, args, PIXELS).is_err(), "{n}")
    }
}
#[test]
fn upstream_examples_and_invalid_args() {
    assert_eq!(
        configured("mod", json!([3, "Space"]), b"15 4 7").unwrap(),
        b"0 1 1"
    );
    assert_eq!(
        configured(
            "change_ip_format",
            json!(["Dotted Decimal", "Hex"]),
            b"192.0.2.1"
        )
        .unwrap(),
        b"c0000201"
    );
    assert_eq!(
        configured("xor", json!([{"option":"Hex","string":"ff00"}]), b"ABC").unwrap(),
        [190, 66, 188]
    );
    assert!(configured("mod", json!([0]), b"1").is_err());
    for n in ["and", "or", "xor", "add", "sub"] {
        assert!(configured(n, json!(["xx"]), b"x").is_err())
    }
    malformed("from_base92", b"~~");
    malformed("decode_netbios_name", b"ZZ");
    malformed("encode_netbios_name", &[0; 17]);
    malformed("a1z26_cipher_decode", b"27");
    malformed("change_ip_format", b"256.0.0.1");
}
proptest! {
 #[test]
 fn batch_byte_properties(d in prop::collection::vec(any::<u8>(),0..80),word in "[A-Z]{1,16}",v in any::<u32>()){
 prop_assert_eq!(run("from_base92",&run("to_base92",&d)),&d[..]);
 for n in ["not","rot13","rot47","atbash_cipher"]{prop_assert_eq!(run(n,&run(n,word.as_bytes())),word.as_bytes())}
 prop_assert_eq!(run("decode_netbios_name",&run("encode_netbios_name",word.as_bytes())),word.as_bytes());
 prop_assert_eq!(run("a1z26_cipher_decode",&run("a1z26_cipher_encode",word.as_bytes())),word.to_lowercase().into_bytes());
 let args=json!(["ff"]);
 for (l,r) in [("xor","xor"),("sub","add")]{prop_assert_eq!(configured(l,args.clone(),&configured(r,args.clone(),&d).unwrap()).unwrap(),&d[..]);}
 prop_assert_eq!(configured("and",args,&d).unwrap(),&d[..]);prop_assert_eq!(run("or",&d),&d[..]);
 let ip=std::net::Ipv4Addr::from(v).to_string();
 prop_assert_eq!(configured("change_ip_format",json!(["Decimal","Dotted Decimal"]),v.to_string().as_bytes()).unwrap(),ip.as_bytes());
 prop_assert_eq!(run("defang_ip_addresses",ip.as_bytes()),ip.replace('.',"[.]").into_bytes());
 prop_assert_eq!(run("mod",v.to_string().as_bytes()),(v%2).to_string().into_bytes());
 let url=format!("https://{word}.org");prop_assert_eq!(run("fang_url",&run("defang_url",url.as_bytes())),url.into_bytes());
 prop_assert_eq!(configured("substitute",json!(["A-Z","A-Z"]),word.as_bytes()).unwrap(),word.as_bytes());
 let h=format!("{v:040x}");prop_assert_eq!(run("extract_hashes",h.as_bytes()),h.as_bytes());
 prop_assert!(String::from_utf8(run("murmurhash3",word.as_bytes())).unwrap().parse::<u32>().is_ok());
 }
}

proptest! {
 #![proptest_config(ProptestConfig::with_cases(12))]
 #[test]
 fn raster_properties(rgb in prop::collection::vec(any::<u8>(),12)){
 let png=configured("generate_image",json!(["RGB",1,2]),&rgb).unwrap();
 let raw=run("extract_rgba",&png);
 for &n in RASTER{
 let data=match n{
 "crop_image"=>configured(n,json!([0,0,2,2]),&png).unwrap(),
 "generate_image"|"render_image"=>continue,
 "resize_image"|"contain_image"|"cover_image"=>configured(n,json!([2,2]),&png).unwrap(),
 "invert_image"|"flip_image"=>run(n,&run(n,&png)),
 _=>run(n,&png)};
 let got=run("extract_rgba",&data);
 prop_assert_eq!(got.split(|b|*b==b',').count(),16,"{}",n);
 if matches!(n,"crop_image"|"flip_image"|"invert_image"|"image_brightness_contrast"|"image_hue_saturation_lightness"|"image_opacity"|"resize_image"|"contain_image"|"cover_image"){prop_assert_eq!(&got,&raw,"{}",n)}
 }
 }
}

#[test]
fn extracted_contracts() {
    let cases: Vec<Value> = serde_json::from_str(include_str!("ported/cases.json")).unwrap();
    let mut failures = Vec::new();
    for row in cases {
        let name = row["name"].as_str().unwrap();
        let Ok(op) = registry::lookup(row["upstream"].as_str().unwrap()) else {
            failures.push(format!("missing {name}"));
            continue;
        };
        assert_eq!(op.name, name);
        assert_eq!(op.metadata.category, row["category"]);
        assert!(!op.metadata.description.contains("<br"), "{name}");
        let schema = (op.schema)();
        let p = schema["properties"].as_object().unwrap();
        assert_eq!(json!(p.keys().collect::<Vec<_>>()), row["keys"], "{name}");
        let ex = op.metadata.example;
        let data = if ex.encoding == "hex" {
            hex::decode(ex.input).unwrap()
        } else {
            ex.input.as_bytes().to_vec()
        };
        let Ok((bytes, _)) = plan(name).execute(data.clone(), DEFAULT_BYTES) else {
            failures.push(format!("bad example {name}"));
            continue;
        };
        if bytes.is_empty() {
            failures.push(format!("empty {name}"));
            continue;
        }
        assert!(
            Plan::compile(
                &[Step {
                    disabled: false,
                    name,
                    args: Arguments::Named(r#"{"not_an_arg":null}"#)
                }],
                1
            )
            .is_err()
        );
        let args = Value::Array(p.values().map(|v| v["default"].clone()).collect());
        assert_eq!(configured(name, args, &data).unwrap(), bytes, "{name}");
        assert_eq!(
            plan(name)
                .execute(data.clone(), bytes.len() - 1)
                .unwrap_err()["code"],
            "LIMIT_EXCEEDED",
            "{name}"
        );
    }
    assert!(failures.is_empty(), "{failures:?}");
}
#[test]
fn extracted_vectors() {
    for (n, i, o) in [
        ("bacon_cipher_decode", "00000 00001 00010", "ABC"),
        (
            "cetacean_cipher_decode",
            "EEEEEEEEEeeEeEEEEEEEEEEEEeeEeEEe",
            "hi",
        ),
        ("mime_decoding", "=?UTF-8?B?SGVsbG8=?=", "Hello"),
        ("rison_encode", r#"{"a":1}"#, "(a:1)"),
        ("offset_checker", "abc\n\nabc", "[abc]\n\n[abc]"),
        ("lzstring_decompress", "օ〶惶䀀", "hello"),
        ("xkcd_random_number", "abc", "4"),
        ("to_table", "1,2", "+---+---+\n| 1 | 2 |\n+---+---+\n"),
        ("css_minify", "/* test */a { color: red }", "a{color:red}"),
    ] {
        assert_eq!(run(n, i.as_bytes()), o.as_bytes(), "{n}")
    }
    assert_eq!(
        configured("text_integer_conversion", json!(["Decimal"]), br#""ABC""#).unwrap(),
        b"4276803"
    );
    assert_eq!(
        configured(
            "template",
            json!(["Hi {{user.name}}"]),
            br#"{"user":{"name":"Chef"}}"#
        )
        .unwrap(),
        b"Hi Chef"
    );
    assert_eq!(
        configured(
            "hmac",
            json!(["key", "SHA-256", "Hex"]),
            b"The quick brown fox jumps over the lazy dog"
        )
        .unwrap(),
        b"f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
    assert_eq!(
        configured("xpath_expression", json!(["string(/a)"]), b"<a>ok</a>").unwrap(),
        b"ok"
    );
    for (n, a) in [
        ("rail_fence_cipher_encode", json!([1])),
        (
            "scatter_chart",
            json!(["Line feed", "Comma", true, "", "", "blue", -1]),
        ),
        ("generate_qr_code", json!(["PNG", 1000000])),
        ("lzstring_compress", json!(["n/a"])),
    ] {
        assert!(configured(n, a, b"abc").is_err(), "{n}")
    }
    for n in [
        "from_bech32",
        "bson_deserialise",
        "rison_decode",
        "extract_exif",
        "parse_qr_code",
        "elf_info",
        "parse_ip_range",
    ] {
        assert!(
            plan(n).execute(b"?!".to_vec(), DEFAULT_BYTES).is_err(),
            "{n}"
        )
    }
}
proptest! {
 #![proptest_config(ProptestConfig::with_cases(16))]
 #[test]
 fn extracted_pairs(s in "[A-HK-TW-Z]{4,32}",data in prop::collection::vec(any::<u8>(),1..36)){
 for (a,b) in [("cetacean_cipher_encode","cetacean_cipher_decode"),("rail_fence_cipher_encode","rail_fence_cipher_decode"),("rot8000","rot8000")]{
 prop_assert_eq!(run(b,&run(a,s.as_bytes())),s.as_bytes());
 }
 let compressed=configured("lzstring_compress",json!(["Base64"]),s.as_bytes()).unwrap();
 prop_assert_eq!(configured("lzstring_decompress",json!(["Base64"]),&compressed).unwrap(),s.as_bytes());
 prop_assert_eq!(run("from_bech32",&run("to_bech32",&data)),data);
 let json=json!({"s":s});
 for (a,b) in [("rison_encode","rison_decode"),("bson_serialise","bson_deserialise")]{
 let result=run(b,&run(a,json.to_string().as_bytes()));
 prop_assert_eq!(serde_json::from_slice::<Value>(&result).unwrap(),json.clone());
 }
 }
}

#[test]
fn extracted_edges() {
    let mut ambiguous = [0_u8; 33];
    ambiguous[32] = 200;
    let encoded = run("to_bech32", &ambiguous);
    assert_eq!(run("from_bech32", &encoded), ambiguous);
    assert_eq!(
        configured(
            "from_bech32",
            json!(["Auto-detect", "Bitcoin scriptPubKey"]),
            &encoded
        )
        .unwrap(),
        format!("0020{}19", "00".repeat(31)).as_bytes()
    );
    assert!(configured("to_bech32", json!(["ø"]), b"hello").is_err());
    let input = "你好世界ABC";
    let args = json!([3, 1]);
    let d = configured("rail_fence_cipher_encode", args.clone(), input.as_bytes()).unwrap();
    assert_eq!(
        configured("rail_fence_cipher_decode", args, &d).unwrap(),
        input.as_bytes()
    );
    let data = [
        8, 86, 166, 220, 137, 114, 230, 195, 84, 185, 195, 131, 197, 206, 224, 154, 9, 67, 212,
        151, 157, 150, 176,
    ];
    assert_eq!(run("from_bech32", &run("to_bech32", &data)), data);
    assert!(configured("parse_ip_range", json!([true, true, true]), b"0.0.0.0/0").is_err());
    assert!(
        plan("php_deserialize")
            .execute(b"s:18446744073709551615:\"\";".to_vec(), DEFAULT_BYTES)
            .is_err()
    );
    assert!(
        plan("rison_decode")
            .execute("!(".repeat(81).into_bytes(), DEFAULT_BYTES)
            .is_err()
    );
}

#[test]
fn lznt1_copy_token() {
    assert_eq!(
        run("lznt1_decompress", &[5, 0xb0, 8, b'A', b'B', b'C', 3, 0x20]),
        b"ABCABCABC"
    );
    malformed("lznt1_decompress", &[2, 0x30, 65]);
}

#[test]
fn more_ported_vectors() {
    assert_eq!(run("protobuf_encode", br#"{"1":150}"#), [8, 150, 1]);
    let s = r#"syntax = "proto3"; message Example {string label=1;}"#;
    let data = configured("protobuf_encode", json!([s]), br#"{"label":"OK"}"#).unwrap();
    assert_eq!(data, [10, 2, 79, 75]);
    let parsed = configured("protobuf_decode", json!([s]), &data).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&parsed).unwrap()["label"],
        "OK"
    );
    assert_eq!(
        configured("jq", json!([".a", true]), br#"{"a":"Chef"}"#).unwrap(),
        b"Chef"
    );
    assert_eq!(run("compare_ssdeep_hashes", b"3:Hn:Hn\n3:Hn:Hn"), b"100");
    assert_eq!(run("generate_de_bruijn_sequence", b""), b"00010111");
    assert!(
        configured(
            "protobuf_encode",
            json!(["import \"../x.proto\";"]),
            br#"{}"#
        )
        .is_err()
    );
    assert!(configured("generate_de_bruijn_sequence", json!([4, 100]), b"").is_err());
    for (a, b) in [
        ("parse_csr", "!"),
        ("parse_x509_certificate", "bad"),
        ("parse_x509_crl", "bad"),
        ("parse_asn1_hex_string", "f"),
        ("jwt_decode", "bad"),
        ("ja3_fingerprint", "ab"),
        ("hassh_client_fingerprint", "ab"),
    ] {
        assert!(
            plan(a)
                .execute(b.as_bytes().to_vec(), DEFAULT_BYTES)
                .is_err(),
            "{a}"
        )
    }
}
proptest! {
 #[test]
 fn more_ported_properties(v in 1..65535u32){
 let j=json!({"1":v});
 let raw=run("protobuf_encode",j.to_string().as_bytes());
 let out=run("protobuf_decode",&raw);
 prop_assert_eq!(serde_json::from_slice::<Value>(&out).unwrap(),j);
 }
}

#[test]
fn typed_protobuf_includes_unknowns_only_when_requested() {
    let schema = "syntax=\"proto3\";message M{uint32 id=1;}";
    let data = [8, 7, 16, 42];
    for show in [true, false] {
        let result = configured("protobuf_decode", json!([schema, show]), &data).unwrap();
        let value: Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(value["id"], 7);
        assert_eq!(value.get("_unknown").is_some(), show);
        if show {
            assert_eq!(value["_unknown"]["2"], 42)
        }
    }
}

#[test]
fn crypto_catalog() {
    let rows: Vec<Value> = serde_json::from_str(include_str!("ported/crypto.json")).unwrap();
    for item in rows {
        let name = item["name"].as_str().unwrap();
        let op = registry::lookup(item["upstream"].as_str().unwrap()).unwrap();
        assert_eq!(op.name, name);
        assert_eq!(op.metadata.category, item["category"]);
        let schema = (op.schema)();
        let props = schema["properties"].as_object().unwrap();
        assert_eq!(
            json!(props.keys().collect::<Vec<_>>()),
            item["keys"],
            "{name}"
        );
        assert!((op.compile)(Arguments::Named(r#"{"unexpected":true}"#)).is_err());
        assert!(configured(name, json!([{}]), b"").is_err(), "{name}");
    }
}
#[test]
fn crypto_known_answers() {
    let key = "0x000102030405060708090a0b0c0d0e0f";
    let data = b"00112233445566778899aabbccddeeff";
    let wrapped = b"1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5";
    assert_eq!(
        configured("AES Key Wrap", json!([key]), data).unwrap(),
        wrapped
    );
    assert_eq!(
        configured("AES Key Unwrap", json!([key]), wrapped).unwrap(),
        data
    );
    assert!(configured("AES Key Unwrap", json!([key]), &[b'0'; 48]).is_err());
    assert_eq!(
        configured(
            "AES Encrypt",
            json!([key, "", "ECB/NoPadding", "Hex"]),
            data
        )
        .unwrap(),
        b"69c4e0d86a7b0430d8cdb78070b4c55a"
    );
    assert!(configured("AES Encrypt", json!([]), data).is_err());
    assert_eq!(
        configured(
            "derive_pbkdf2_key",
            json!(["password", 160, 1, "SHA1", "salt"]),
            b""
        )
        .unwrap(),
        b"0c60c80f961f0e71f3a9b524af6012062fe037a6"
    );
    assert_eq!(
        configured(
            "derive_hkdf_key",
            json!([
                "0x000102030405060708090a0b0c",
                "0xf0f1f2f3f4f5f6f7f8f9",
                "SHA256",
                "with salt",
                42
            ]),
            &[11; 22]
        )
        .unwrap(),
        b"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
    assert_eq!(
        run("sha0", b"abc"),
        b"0164b8a914cd2a5e74c4f7ff082c4d97f1edf880"
    );
    assert_eq!(
        run("has_160", b"abc"),
        b"975e810488cf2a3d49838478124afce4b1c78804"
    );
    assert_eq!(
        configured("rc4", json!(["Key"]), b"Plaintext").unwrap(),
        b"bbf316e8d940af0ad3"
    );
    assert!(run("generate_hotp", b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").ends_with(b"755224"));
    assert!(configured("scrypt", json!(["salt", 1048576, 128, 15]), b"x").is_err());
    assert!(configured("argon2", json!(["somesalt", 1, 999999999]), b"x").is_err());
}
proptest! {
 #[test]
 fn crypto_pairs(data in prop::collection::vec(any::<u8>(),1..98)){
 for (alg,key,iv) in [("aes","0123456789abcdef","abcdef0123456789"),("blowfish","0123456789abcdef","12345678"),("des","12345678","abcdefgh"),("rc2","0123456789abcdef","12345678"),("sm4","0123456789abcdef0123456789abcdef","abcdef0123456789abcdef0123456789"),("rc6","0123456789abcdef","abcdef0123456789")]{
 let args=json!([key,iv]);
 let c=configured(&format!("{alg}_encrypt"),args.clone(),&data).unwrap();
 let d=configured(&format!("{alg}_decrypt"),args,&c).unwrap();
 prop_assert_eq!(d,&data[..],"{}",alg);
 }
 }
}

#[test]
fn generated_values_and_formats() {
    let u = run("generate_uuid", b"");
    assert_eq!(u.len(), 36);
    assert_eq!(u[14], b'4');
    assert!(b"89ab".contains(&u[19]));
    let text = configured("generate_lorem_ipsum", json!([5, "Words"]), b"").unwrap();
    assert_eq!(
        std::str::from_utf8(&text)
            .unwrap()
            .split_whitespace()
            .count(),
        5
    );
    assert!(run("get_time", b"").iter().all(u8::is_ascii_digit));
    assert_eq!(
        configured(
            "pseudo_random_integer_generator",
            json!([3, 2, 2, "Comma"]),
            b""
        )
        .unwrap(),
        b"2,2,2"
    );
    assert_eq!(
        configured("pseudo_random_number_generator", json!([33, "Raw"]), b"")
            .unwrap()
            .len(),
        33
    );
    let mut sorted = run("shuffle", b"A\nC\nB");
    sorted.sort();
    assert_eq!(sorted, b"\n\nABC");
    assert!(
        configured(
            "generate_totp",
            json!(["test", 8, 0, 30, 59]),
            b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        )
        .unwrap()
        .ends_with(b"94287082")
    );
    assert!(configured("bcrypt", json!([25]), b"sample").is_err());
    assert!(configured("avro_to_json", json!([]), b"invalid").is_err());
    assert!(configured("javascript_parser", json!([]), b"const = ;").is_err());
    assert!(
        run("javascript_parser", b"let n=3;")
            .windows(19)
            .any(|w| w == b"VariableDeclaration")
    );
    assert!(configured("public_key_from_certificate", json!([]), b"invalid").is_err());
}
#[test]
fn crypto_gcm_and_limited_costs() {
    let key = "0x00000000000000000000000000000000";
    let iv = "0x000000000000000000000000";
    let args = json!([key, iv, "GCM"]);
    let mut c = configured("aes_encrypt", args.clone(), &[0; 16]).unwrap();
    assert_eq!(
        c,
        b"0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    );
    assert_eq!(
        configured("aes_decrypt", args.clone(), &c).unwrap(),
        vec![0; 16]
    );
    c[0] = b'1';
    assert!(configured("aes_decrypt", args, &c).is_err());
    assert_eq!(
        configured("cmac", json!(["0x2b7e151628aed2a6abf7158809cf4f3c"]), b"").unwrap(),
        b"bb1d6929e95937287fa37d129b756746"
    );
    assert_eq!(
        configured("gost_hash", json!(["GOST R 34.11 (2012)", 512]), b"abc")
            .unwrap()
            .len(),
        128
    );
    assert_eq!(
        configured(
            "argon2",
            json!(["somesalt", 1, 32, 1, 32, "Argon2id", "Raw hash"]),
            b"abc"
        )
        .unwrap()
        .len(),
        32
    );
}

#[test]
fn crypto_sample_contracts() {
    let rows: Vec<Value> = serde_json::from_str(include_str!("ported/crypto.json")).unwrap();
    let mut errors = Vec::new();
    for item in rows {
        let name = item["name"].as_str().unwrap();
        let entry = registry::lookup(name).unwrap();
        let ex = entry.metadata.example;
        let data = if ex.encoding == "hex" {
            hex::decode(ex.input).unwrap()
        } else {
            ex.input.as_bytes().to_vec()
        };
        let schema = (entry.schema)();
        let args: Value = serde_json::from_str(ex.args).unwrap();
        let ordered = Value::Array(
            schema["properties"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(k, p)| args.get(k).unwrap_or(&p["default"]).clone())
                .collect(),
        );
        let op = (entry.compile)(Arguments::Named(ex.args)).unwrap();
        match op.apply(data.clone(), DEFAULT_BYTES) {
            Ok(v) if !v.is_empty() => {
                let replay = configured(name, ordered, &data).unwrap();
                if !ex.variable_output {
                    assert_eq!(replay, v, "{name}");
                    assert!(op.apply(data, v.len() - 1).is_err(), "{name}")
                }
                if name == "avro_to_json" {
                    assert_eq!(v, b"42")
                }
                if name == "ls47_decrypt" {
                    assert_eq!(v, b"hello---")
                }
            }
            other => errors.push(format!("{name} {other:?}")),
        }
    }
    assert!(errors.is_empty(), "{errors:?}");
    for name in ["rc4", "rc4_drop"] {
        assert!(configured(name, json!(["0x"]), b"abc").is_err());
    }
}

#[test]
fn authenticated_transforms() {
    let k = "0123456789abcdef0123456789abcdef";
    let signed = configured("jwt_sign", json!([k]), br#"{"a":1}"#).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&configured("jwt_verify", json!([k]), &signed).unwrap())
            .unwrap(),
        json!({"a":1})
    );
    assert!(configured("jwt_verify", json!([k, "HS384"]), &signed).is_err());
    assert!(configured("jwt_verify", json!([k]), b"eyJhbGciOiJub25lIn0.e30.").is_err());
    assert!(configured("jwt_sign", json!([]), b"{}").is_err());
    let f = json!(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]);
    let token = configured("fernet_encrypt", f.clone(), b"a\x00\xff").unwrap();
    assert_eq!(
        configured("fernet_decrypt", f.clone(), &token).unwrap(),
        b"a\x00\xff"
    );
    assert!(configured("fernet_decrypt", f, &token[..30]).is_err());
    let keys = String::from_utf8(run("generate_ecdsa_key_pair", b"")).unwrap();
    let (public, private) = keys.split_at(keys.find("-----BEGIN PRIVATE KEY").unwrap());
    let public = public.trim();
    let private = private.trim();
    let pk = run("public_key_from_private_key", private.as_bytes());
    assert_eq!(
        String::from_utf8(pk)
            .unwrap()
            .split_whitespace()
            .collect::<String>(),
        public.split_whitespace().collect::<String>()
    );
    let sig = configured("ecdsa_sign", json!([private]), b"Hello").unwrap();
    for (msg, want) in [("Hello", "Verified OK"), ("HELLO", "Verification Failure")] {
        assert_eq!(
            configured(
                "ecdsa_verify",
                json!(["ASN.1 HEX", "SHA-256", public, msg]),
                &sig
            )
            .unwrap(),
            want.as_bytes()
        );
    }
}
#[test]
fn gost_vectors() {
    let k = "0x8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef";
    let alg = "GOST R 34.12 (Kuznyechik, 2015)";
    let data = b"1122334455667700ffeeddccbbaa9988";
    let args = json!([k, "", "Hex", "Hex", alg, "E-TEST", "ECB", "NO", "NO"]);
    let out = configured("gost_encrypt", args.clone(), data).unwrap();
    assert_eq!(out, b"7f679d90bebc24305a468d42b9d4edcd");
    assert_eq!(configured("gost_decrypt", args, &out).unwrap(), data);
    assert!(configured("gost_decrypt", json!([k]), b"aabb").is_err());
    let wrapped = configured("gost_key_wrap", json!([k, "12345678"]), data).unwrap();
    assert_eq!(
        configured("gost_key_unwrap", json!([k, "12345678"]), &wrapped).unwrap(),
        data
    );
    let tag = String::from_utf8(configured("gost_sign", json!([k]), data).unwrap()).unwrap();
    assert_eq!(
        configured("gost_verify", json!([k, "", tag]), data).unwrap(),
        b"true"
    );
    assert_eq!(
        configured("gost_verify", json!([k, "", tag]), b"changed").unwrap(),
        b"false"
    );
}

#[test]
fn crypto_fixture_verification() {
    for (enc, dec) in [
        ("sm2_encrypt", "sm2_decrypt"),
        ("fernet_encrypt", "fernet_decrypt"),
        ("gost_encrypt", "gost_decrypt"),
        ("gost_key_wrap", "gost_key_unwrap"),
    ] {
        let e = registry::lookup(enc).unwrap();
        let d = registry::lookup(dec).unwrap();
        let forward = (e.compile)(Arguments::Named(e.metadata.example.args)).unwrap();
        let reverse = (d.compile)(Arguments::Named(d.metadata.example.args)).unwrap();
        let raw = b"0123456789abcdef";
        let mut ct = forward.apply(raw.to_vec(), DEFAULT_BYTES).unwrap();
        assert_eq!(
            reverse.apply(ct.clone(), DEFAULT_BYTES).unwrap(),
            raw,
            "{enc}"
        );
        if enc != "gost_encrypt" {
            let idx = ct.len() - 4;
            ct[idx] = if ct[idx] == b'0' { b'1' } else { b'0' };
            assert!(reverse.apply(ct, DEFAULT_BYTES).is_err(), "{dec}");
        }
    }
    for (n, expected) in [
        ("ecdsa_verify", "Verified OK"),
        ("gost_verify", "true"),
        ("sm2_decrypt", "Hello"),
        ("fernet_decrypt", "Hello"),
    ] {
        let op = registry::lookup(n).unwrap();
        let ex = op.metadata.example;
        assert_eq!(
            (op.compile)(Arguments::Named(ex.args))
                .unwrap()
                .apply(ex.input.as_bytes().to_vec(), DEFAULT_BYTES)
                .unwrap(),
            expected.as_bytes(),
            "{n}"
        );
    }
}

#[test]
fn crypto_signature_width_and_sm4_modes() {
    let der = b"300702010102020102";
    for fmt in ["P1363 HEX", "JSON Web Signature"] {
        let wire =
            configured("ecdsa_signature_conversion", json!(["ASN.1 HEX", fmt]), der).unwrap();
        assert_eq!(wire.len(), if fmt == "P1363 HEX" { 128 } else { 86 });
        assert_eq!(
            configured(
                "ecdsa_signature_conversion",
                json!([fmt, "ASN.1 HEX"]),
                &wire
            )
            .unwrap(),
            der
        );
    }
    assert!(
        configured(
            "ecdsa_signature_conversion",
            json!(["P1363 HEX", "ASN.1 HEX"]),
            b""
        )
        .is_err()
    );
    let key = "0123456789abcdeffedcba9876543210";
    let args = json!([key, "", "ECB/NoPadding", "Hex", "Hex"]);
    let out = configured("sm4_encrypt", args.clone(), key.as_bytes()).unwrap();
    assert_eq!(out, b"681edf34d206965e86b3e94f536e4246");
    for mode in [
        "CBC",
        "ECB",
        "CTR",
        "CFB",
        "OFB",
        "CBC/NoPadding",
        "ECB/NoPadding",
    ] {
        let args = json!([key, "000102030405060708090a0b0c0d0e0f", mode]);
        let data = if mode.ends_with("/NoPadding") {
            &key.as_bytes()[..16]
        } else {
            b"partial-final-block".as_slice()
        };
        let cipher = configured("sm4_encrypt", args.clone(), data).unwrap();
        assert_eq!(
            configured("sm4_decrypt", args, &cipher).unwrap(),
            data,
            "{mode}"
        );
    }
}

fn fixture_args(n: &str) -> Value {
    let x = registry::lookup(n).unwrap().metadata.example;
    serde_json::from_str(x.args).unwrap()
}
#[test]
fn public_key_interop() {
    let pubkey = fixture_args("rsa_encrypt")["rsa_public_key_pem"].clone();
    let secret = fixture_args("rsa_sign")["rsa_private_key_pem"].clone();
    let raw = b"Hello\0\xff";
    let ct = configured("rsa_encrypt", json!([pubkey]), raw).unwrap();
    assert_eq!(
        configured("rsa_decrypt", json!([secret]), &ct).unwrap(),
        raw
    );
    assert!(configured("rsa_decrypt", json!([secret]), &ct[..42]).is_err());
    let mut sig = configured("rsa_sign", json!([secret]), b"Hello").unwrap();
    let verify = |s: &[u8]| configured("rsa_verify", json!([pubkey, "Hello"]), s).unwrap();
    assert_eq!(verify(&sig), b"Verified OK");
    sig[0] ^= 1;
    assert_eq!(verify(&sig), b"Verification Failure");
    for k in [pubkey, secret] {
        let jwk = run("pem_to_jwk", k.as_str().unwrap().as_bytes());
        let pem = run("jwk_to_pem", &jwk);
        assert_eq!(run("pem_to_jwk", &pem), jwk);
    }
    assert!(configured("jwk_to_pem", json!([]), br#"{"kty":"RSA"}"#).is_err());
    assert!(configured("generate_rsa_key_pair", json!([256]), b"").is_err());
}
#[test]
fn pgp_authentication() {
    let pk = fixture_args("pgp_encrypt")["public_key_of_recipient"].clone();
    let sk = fixture_args("pgp_decrypt")["private_key_of_recipient"].clone();
    let raw = b"Hello\0\xff";
    let msg = configured("pgp_encrypt_and_sign", json!([sk, "", pk]), raw).unwrap();
    let verify = |s: &[u8]| configured("pgp_decrypt_and_verify", json!([pk, sk]), s);
    assert_eq!(verify(&msg).unwrap(), raw);
    let unsigned = configured("pgp_encrypt", json!([pk]), raw).unwrap();
    assert!(verify(&unsigned).is_err());
    assert_eq!(
        configured("pgp_decrypt", json!([sk]), &unsigned).unwrap(),
        raw
    );
    assert!(configured("pgp_verify", json!([pk]), raw).is_err());
}
#[test]
fn local_analysis_vectors() {
    assert!(
        String::from_utf8(run("disassemble_x86", b"90 c3"))
            .unwrap()
            .contains("nop")
    );
    assert!(
        String::from_utf8(run("disassemble_arm", b"1eff2fe1"))
            .unwrap()
            .contains("bx")
    );
    for n in [
        "disassemble_x86",
        "disassemble_arm",
        "optical_character_recognition",
    ] {
        assert!(configured(n, json!([]), b"invalid").is_err());
    }
}
#[test]
#[ignore = "Requires local Tesseract with eng"]
fn english_ocr() {
    let x = registry::lookup("optical_character_recognition")
        .unwrap()
        .metadata
        .example;
    let png = hex::decode(x.input).unwrap();
    assert_eq!(
        configured("optical_character_recognition", json!([false]), &png).unwrap(),
        b"HELLO"
    );
    assert!(
        String::from_utf8(run("optical_character_recognition", &png))
            .unwrap()
            .contains("Confidence: ")
    );
}

#[test]
fn digest_listing_and_rotors() {
    let hashes = configured("generate_all_hashes", json!(["256", false]), b"abc").unwrap();
    let lines = std::str::from_utf8(&hashes).unwrap();
    assert!(lines.lines().all(|x| x.len() == 64));
    assert!(lines.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    assert!(configured("generate_all_hashes", json!(["bad"]), b"abc").is_err());
    assert!(
        configured(
            "lorenz",
            json!([
                "SZ40",
                "No Pattern",
                false,
                "Send",
                "Plaintext",
                "Plaintext",
                "5/8/9",
                0
            ]),
            b"A"
        )
        .is_err()
    );
    assert!(configured("sigaba", json!(["AAA"]), b"A").is_err());
    for (n, a) in [
        ("sigaba", r#"{"sigaba_mode":"Decrypt"}"#),
        ("lorenz", r#"{"mode":"Receive"}"#),
    ] {
        let op = registry::lookup(n).unwrap();
        let ct = run(n, b"HELLOWORLD");
        let plain = (op.compile)(Arguments::Named(a))
            .unwrap()
            .apply(ct, DEFAULT_BYTES)
            .unwrap();
        assert_eq!(plain, b"HELLOWORLD", "{n}");
    }
}
#[test]
fn independent_public_key_vectors() {
    for n in [
        "rsa_verify",
        "rsa_decrypt",
        "pgp_verify",
        "pgp_decrypt_and_verify",
        "pgp_decrypt",
    ] {
        let op = registry::lookup(n).unwrap();
        let x = op.metadata.example;
        let input = if x.encoding == "hex" {
            hex::decode(x.input).unwrap()
        } else {
            x.input.as_bytes().to_vec()
        };
        let v = (op.compile)(Arguments::Named(x.args))
            .unwrap()
            .apply(input, DEFAULT_BYTES)
            .unwrap();
        assert_eq!(
            v,
            if n == "rsa_verify" {
                b"Verified OK".as_slice()
            } else {
                b"Hello"
            },
            "{n}"
        );
    }
}

proptest! {
 #![proptest_config(ProptestConfig::with_cases(12))]
 #[test]
 fn public_key_binary_roundtrips(data in prop::collection::vec(any::<u8>(),0..128)){
 for (enc,dec) in [("rsa_encrypt","rsa_decrypt"),("pgp_encrypt_and_sign","pgp_decrypt_and_verify")]{
 let apply=|name:&str,bytes:Vec<u8>|{
 let entry=registry::lookup(name).unwrap();
 (entry.compile)(Arguments::Named(entry.metadata.example.args)).unwrap().apply(bytes,DEFAULT_BYTES)
 };
 let mut encrypted=apply(enc,data.clone()).unwrap();
 prop_assert_eq!(apply(dec,encrypted.clone()).unwrap(),data.clone());
 encrypted.truncate(encrypted.len()/2);
 prop_assert!(apply(dec,encrypted).is_err());
 }
 }
}
#[test]
fn pgp_rejects_other_signer() {
    let pair = configured("generate_pgp_key_pair", json!(["ECC-256"]), b"").unwrap();
    let pair: Value = serde_json::from_slice(&pair).unwrap();
    let op = registry::lookup("pgp_verify").unwrap();
    assert!(
        configured(
            "pgp_verify",
            json!([pair["publicKey"]]),
            op.metadata.example.input.as_bytes()
        )
        .is_err()
    );
}

#[test]
fn md6_external_vector() {
    assert_eq!(
        run("md6", b""),
        b"bca38b24a804aa37d821d31af00f5598230122c5bbfc4c4ad5ed40e4258f04ca"
    );
    for args in [
        json!([0]),
        json!([513]),
        json!([256, -1]),
        json!([256, 256]),
        json!([256, 64, "x".repeat(65)]),
    ] {
        assert!(configured("md6", args, b"x").is_err());
    }
    assert_ne!(
        configured("md6", json!([256, 0, "secret"]), b"test").unwrap(),
        run("md6", b"test")
    );
}
proptest! {
 #[test]
 fn md6_width(size in 1usize..=512,data in prop::collection::vec(any::<u8>(),0..1024)){
 let out=configured("md6",json!([size]),&data).unwrap();
 prop_assert_eq!(hex::decode(out).unwrap().len(),size.div_ceil(8));
 }
}

#[test]
fn comparison_vectors_and_limits() {
    for n in ["argon2_compare", "bcrypt_compare"] {
        let op = registry::lookup(n).unwrap();
        let args = fixture_args(n);
        let hash = args
            .as_object()
            .unwrap()
            .values()
            .next()
            .unwrap()
            .as_str()
            .unwrap();
        let check = (op.compile)(Arguments::Named(op.metadata.example.args)).unwrap();
        assert_eq!(check.apply(b"password".to_vec(), 128).unwrap(), b"Match");
        assert_eq!(check.apply(b"other".to_vec(), 128).unwrap(), b"No match");
        assert!(check.apply(vec![255], 128).is_err());
        assert!(configured(n, json!(["not a hash"]), b"x").is_err());
        let expensive = hash.replace("m=256", "m=9999999").replace("$04$", "$31$");
        assert!(configured(n, json!([expensive]), b"x").is_err());
    }
}
#[test]
fn cipher_saber_vector() {
    let s = hex::decode(
        "6f6d0babf3aa6719031530edb677ca74e0089dd0e7b8854356bb1448e37cdbefe7f3a84f4f5fb3fd",
    )
    .unwrap();
    assert_eq!(
        configured("CipherSaber2 Decrypt", json!(["asdfg", 1]), &s).unwrap(),
        b"This is a test of CipherSaber."
    );
    assert!(configured("ciphersaber2_decrypt", json!(["key"]), &s[..9]).is_err());
    assert!(configured("ciphersaber2_encrypt", json!(["key", 0]), b"x").is_err());
}
proptest! {
 #[test]
 fn cipher_saber_binary(bytes in prop::collection::vec(any::<u8>(),0..150), rounds in 1..32u8){
 let args=json!(["test-key",rounds]);
 let ct=configured("ciphersaber2_encrypt",args.clone(),&bytes).unwrap();
 prop_assert_eq!(ct.len(),bytes.len()+10);
 prop_assert_eq!(configured("ciphersaber2_decrypt",args,&ct).unwrap(),bytes);
 }
}
#[test]
fn session_contract() {
    for alg in ["sha1", "sha256"] {
        let args = json!(["local-test-only", "cookie-session", alg]);
        let token = configured("flask_session_sign", args.clone(), br#"{"test":1}"#).unwrap();
        let value: Value = serde_json::from_slice(
            &configured("flask_session_verify", args.clone(), &token).unwrap(),
        )
        .unwrap();
        assert_eq!(value["valid"], true);
        assert_eq!(value["payload"], json!({"test":1}));
        assert!(value["timestamp"].is_number());
        assert_eq!(
            serde_json::from_slice::<Value>(&run("flask_session_decode", &token)).unwrap(),
            value["payload"]
        );
        assert!(configured("flask_session_verify", json!(["other"]), &token).is_err());
        let mut edited = token;
        edited[1] ^= 1;
        assert!(configured("flask_session_verify", args, &edited).is_err());
    }
    assert!(configured("flask_session_decode", json!([]), b"bad").is_err());
    assert!(configured("flask_session_sign", json!(["k"]), b"not json").is_err());
}
#[test]
fn local_adapter_vectors() {
    assert_eq!(
        configured(
            "jsonata_query",
            json!([".users[].name"]),
            br#"{"users":[{"name":"Ada"},{"name":"Linus"}]}"#
        )
        .unwrap(),
        br#"["Ada","Linus"]"#
    );
    for expr in ["env", "..", "repeat(.)", "[", "$ENV"] {
        assert!(configured("jsonata_query", json!([expr]), b"{}").is_err());
    }
    let src = registry::lookup("microsoft_script_decoder")
        .unwrap()
        .metadata
        .example
        .input;
    assert!(
        String::from_utf8(run("microsoft_script_decoder", src.as_bytes()))
            .unwrap()
            .contains("var my_msg")
    );
    assert!(configured("microsoft_script_decoder", json!([]), b"plain").is_err());
    assert_eq!(
        configured("play_media", json!(["Hex"]), b"4f67675300").unwrap(),
        b"OggS\0"
    );
    assert!(configured("play_media", json!([]), b"not media").is_err());
    let before = std::time::Instant::now();
    assert_eq!(configured("sleep", json!([12]), b"raw").unwrap(), b"raw");
    assert!(before.elapsed() >= std::time::Duration::from_millis(10));
    for t in [-1, 60001] {
        assert!(configured("sleep", json!([t]), b"").is_err());
    }
}
#[test]
fn yara_local_scan() {
    let rules = r#"rule Demo { meta: label="ok" strings: $a="Hello" condition: $a }"#;
    let out = configured(
        "yara_rules",
        json!([rules, true, true, true]),
        b"Hello Hello",
    )
    .unwrap();
    let text = String::from_utf8(out).unwrap();
    for fragment in ["Demo", "label", "2 times", "Pos 6", "length 5", "$a"] {
        assert!(text.contains(fragment), "{text}");
    }
    assert!(
        configured("yara_rules", json!([rules]), b"other")
            .unwrap()
            .is_empty()
    );
    for bad in ["bad", r#"include "file""#] {
        assert!(configured("yara_rules", json!([bad]), b"x").is_err());
    }
}

#[test]
fn network_previews_are_offline() {
    let output = configured(
        "HTTP request",
        json!(["POST", "https://example.invalid/post", "X-Test: local"]),
        b"test",
    )
    .unwrap();
    let v: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(v["sent"], false);
    assert_eq!(v["body_bytes"], 4);
    assert!(configured("http_request", json!(["GET", "file:///data"]), b"").is_err());
    assert!(
        configured(
            "http_request",
            json!(["GET", "https://example.invalid", "Host: other"]),
            b""
        )
        .is_err()
    );
    let dns: Value = serde_json::from_slice(&run("DNS over HTTPS", b"example.org")).unwrap();
    assert_eq!(dns["sent"], false);
    assert!(
        dns["url"]
            .as_str()
            .unwrap()
            .ends_with("?name=example.org&type=A&cd=false")
    );
    assert!(configured("dns_over_https", json!([]), b"a.test&other=x").is_err());
    assert!(
        configured(
            "dns_over_https",
            json!(["http://example.invalid"]),
            b"example.org"
        )
        .is_err()
    );
}
