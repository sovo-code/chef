---
name: chef
description: Use the Rust chef data transformation CLI for local byte conversions, Unicode text, checksums, AES interoperability, UUID, Avro, JavaScript syntax trees, QR codes, CSS, SVG charts, LZString, BSON, Protobuf, local raster images, byte operations, local packet headers, Morse code, PEM, OID, TLV, gzip or zlib, CSV, TSV, YAML, JSON, XML, CBOR, MessagePack, data analysis, branching and supported CyberChef-style JSON recipes. Use when the user requests chef or a repeatable local conversion. Excludes Chef infrastructure automation and cooking.
---

# Chef data transformations

Use the project's chef binary and prefer --json for automation. In a checkout use cargo run --locked -- in place of chef. The TUI requires a human terminal.

### Choose a command

Use `chef ops search QUERY --json`, then `chef ops describe NAME --json`. The cli field gives the preferred category invocation. Read arg_order for positional recipe arguments, and use `chef ops schema NAME --json` for named arguments. For a stable machine interface use `chef run --op NAME --args '{}' --json`. Only a short allowlist of operations accepts a bare top-level name.

Select encode/decode/compress/decompress with --format, hash with --algorithm, text/time with --action, and analyze/extract with --type. For JSON-based conversions use `chef convert --from yaml --to json`. For measurements use `chef convert --action distance --args '{"from":"km","to":"m"}'`. Multiple steps in a conversion are visible with --trace. A named --args object applies to the last step. Choose either --uppercase or --args for hash.

For raster transformations use `chef image --action`. Read the image with -i and write the binary result with -o. PNG is the default transformation output. For JPEG use the format action. For a reproducible example run `chef recipe run skills/chef/examples/pixels.json -i skills/chef/examples/pixels.hex --trace --json` to create, flip and inspect a two-pixel image. The render action emits HTML source text. Never execute returned markup. For byte operations the key string defaults to hexadecimal. To use another encoding supply a key object with option and string.

For local packet data use analyze --type. Check input format first. parse_udp defaults to hex text, strip_udp_header takes raw bytes. Parsing never contacts a host. For digest sizes, read the schema before selecting a variant. Use strings for SHA2 size and an integer bit count for SHAKE. Treat generated HTML as untrusted text.

Audit imported recipes with `chef recipe audit FILE --json`. Check compatible and issues even when ok is true. The audit tests compilation only. Validate before running. The following commands use the checkout root. Resolve [examples](examples/) relative to the skill directory when installed separately.

```sh
chef ops categories --json
chef ops search base64 --category encoding --json
chef ops describe from_base64 --json
chef ops schema from_base64 --json
chef ops example yaml_to_json --json
chef ops list --category flow --json
chef run --op from_base64 SGVsbG8= --json
chef encode --format hex Hello --json
chef hash --algorithm sha256 abc --uppercase --json
chef analyze --type median 1,3,2 --json
chef ops list --category image --json
chef ops schema resize_image --json
chef ops example extract_rgba --json
chef encode --format base92 AB --json
chef text --action rot13 Hello --json
chef convert --action not abc --json
chef ops list --category network --json
chef ops schema sha2 --json
chef hash --algorithm sha3 abc --json
chef analyze --type crc_checksum 123456789 --json
chef encode --format morse_code SOS --json
chef ops example parse_tlv --json
chef recipe run skills/chef/examples/udp-payload.json -i skills/chef/examples/udp.hex --trace --json
chef ops describe unzip --json
chef ops example lz4_decompress --json
chef encode --format varint 300 --json
chef text --action remove_diacritics café --json
chef ops example translate_datetime_format --json
chef recipe audit skills/chef/examples/rows.json --json
chef recipe validate skills/chef/examples/decode.json --json
chef recipe run skills/chef/examples/decode.json -i skills/chef/examples/input.txt --trace --json
```

Pass exact text as a positional argument or use `-i` to avoid shell newline and encoding changes. For binary, sensitive or large results use `-o` with an intended file path, which overwrites existing files. Do not pass sensitive data on the command line. Use `--max-output` to bound each step, including decompression. Trace entries report sizes and timing. They do not suppress the final payload.

Check exit status and `ok`. For bytes, `output.data` is Base64 transport encoding. Use `utf8_decode` as a final step only when text is intended. With `-o`, report the path and byte count. On error inspect the zero-based step and error code. Correct invalid parameters using the live schema. If a limit is exceeded, report the limit before increasing resource use.

### Branches and structured files

Read [rows.json](examples/rows.json) for a Fork → JSON Pointer → Merge recipe. Use one JSON object per line with an id field and no trailing empty line. A Fork applies the body separately to each segment. Subsection applies it to regex matches or the first capture. Merge defaults to closing all levels. Pass [false] to close only the innermost branch. Register captures are available as $R0, $R1 in later string parameters. Keep loops small, use labels within one branch, then inspect trace entries by original step index. Return stops the current branch. Repeated steps count toward meta.steps.

For structured inputs use yaml_to_json, tsv_to_json, cbor_decode or from_messagepack before JSON Pointer. Binary results in --json use Base64. For byte-level statistics inspect chi_square, frequency_distribution and scan_for_embedded_files. Signature hits are candidates only. Magic tries limited text decoding. Check describe and audit against the local build before relying on upstream parameters.
### Archives and text codecs

Discover formats with `chef compress --help` and use the same selector for decompression. Choose gzip, zlib, raw, bzip2, lz4 (frame), lzma (LZMA-Alone), zip or tar. ZIP and TAR create one file. For reading, select an exact member with `chef decompress --format zip -i input.zip --args '{"member":"nested/data.csv"}' --json`. If omitted, the first regular file is returned. The archive path is never used as an output path. Password-protected archives are unsupported. Set --max-output for untrusted input.

Use `chef ops describe decode_text --json` for the supported encoding names. Decode to UTF-8 before text steps. For instance, a recipe may contain `{"op":"decode_text","args":["GBK"]}`. Use `chef encode --format text` to write another character set. A binary result is Base64-wrapped in JSON. For dates, inspect the preset, format and fixed offset fields before running. Local date operations return text and accept a subset of upstream patterns. Power sets and case permutations are limited to 16 positions.
Use [zip-gbk-csv.json](examples/zip-gbk-csv.json) for a ZIP containing a GBK-encoded data.csv. Edit the third unzip argument for a different member or the first decode_text argument for a different character set. The result is a JSON row array with the header retained. Example invocation follows.

```sh
chef recipe validate skills/chef/examples/zip-gbk-csv.json --json
```

## Local format and code operations

Use the category selector in the operation's `cli` field. Check `args` for named CLI settings and `arg_order` for positional recipe arrays. For the [LZString example](examples/lzstring.json), the first step decodes the input file and the next two round-trip Hello through LZString Base64.

```sh
chef ops list --category code --json
chef code --action css_minify a{color:red} --json
chef ops example scatter_chart --json
chef ops schema protobuf_decode --json
chef ops example parse_qr_code --json
chef recipe run skills/chef/examples/lzstring.json -i skills/chef/examples/input.txt --trace --json
```

Use `image --action generate_qr_code` for PNG bytes and `chart --type scatter` for SVG text. Treat HTML and SVG from untrusted input as data. Opening map HTML can fetch remote resources. Use simple paths for jq and JPath. JWT decoding provides no authenticity check. For Protobuf use a self-contained schema. In the TUI select a category with F2, search the operation name, add with Enter, then Tab and Enter to edit parameters.

## Interoperability and generated values

Read `example.args` along with the input and encoding. These parameters are public test data. Never substitute them for a missing user key or reuse a test nonce on real data. Do not ask users to paste secrets in chat. The CLI command line and saved recipe files can expose arguments. The TUI displays and saves values in plain text. HOTP and TOTP output includes the secret in a URI.

```sh
chef ops list --category crypto --json
chef ops schema aes_encrypt --json
chef ops schema jwt_verify --json
chef ops example ecdsa_verify --json
chef ops example fernet_decrypt --json
chef ops example avro_to_json --json
chef ops example javascript_parser --json
chef generate --type uuid --json
chef recipe run skills/chef/examples/aes-gcm-test.json -i skills/chef/examples/input.txt --trace --json
```

The [AES-GCM interoperability fixture](examples/aes-gcm-test.json) uses a fixed public test key and nonce. It returns Hello. The AES encryption step appends a 16-byte tag. An empty tag argument on decryption reads it from the end of the input. The same associated data must be supplied to both steps.

When `example.variable_output` is true, check output shape and constraints. UUID, random, time-based and salted outputs may differ across runs. Use `convert --from avro --to json` for Avro container files and `code --action javascript_parser` for parsing JavaScript without executing it.

For JWT signature verification, choose the expected HMAC algorithm explicitly. `jwt_verify` checks the signature and returns the JSON payload. Check time and audience claims separately. For ECDSA, use P-256 or secp256k1 with SHA-256. Read the verification result text. A successful process can report `Verification Failure` for ECDSA or `false` for a MAC mismatch. Avoid exposing PEM private keys or generated key pairs. Key material in built-in examples is public test data.

## Key formats and local inspection

```sh
chef ops describe rsa_verify --json
chef ops example rsa_verify --json
chef ops example pgp_decrypt_and_verify --json
chef ops example pem_to_jwk --json
chef code --action disassemble_x86 90c3 --json
chef code --action disassemble_arm 1eff2fe1 --json
chef ops describe optical_character_recognition --json
chef hash --algorithm generate_all_hashes abc --json
chef hash --algorithm md6 abc --json
```

Use `crypto --action` for RSA and OpenPGP. Inspect `ops describe` for the ordered fields. The RSA verification input is the signature. Only `Verified OK` confirms success. Use `pgp_decrypt_and_verify` for signed encrypted messages. A decrypted byte result is Base64 in JSON. GnuPG Tag 20 packets are unsupported. Use `convert --from pem --to jwk` for RSA or reverse the pair for JWK to PEM. Treat private output as sensitive. Never use example keys for real data or include private material in logs.

Use `image --action optical_character_recognition -i FILE --json` with local Tesseract and English data. The executable can be selected with CHEF_TESSERACT. Disassembly accepts hexadecimal text and returns a listing without running the bytes.

## Local checks and network previews

```sh
chef ops example jsonata_query --json
chef ops example yara_rules --json
chef ops describe http_request --json
chef analyze --type dns_over_https example.org --json
chef ops example flask_session_verify --json
chef ops describe argon2_compare --json
chef ops describe bcrypt_compare --json
chef ops describe ciphersaber2_decrypt --json
chef ops describe microsoft_script_decoder --json
chef ops describe play_media --json
chef ops example sleep --json
```

`jsonata_query` supports a limited jaq path syntax, including `.items[].name`. YARA uses inline rules and the local yr runtime. Media validation returns bytes. Script decoding returns inert text. Never execute decoded text. Verify Flask sessions with the application's key before trusting decoded JSON. Verification does not enforce expiration. Password comparisons take one UTF-8 value on stdin and return Match or No match. Never log secret input.

Use `analyze --type http_request` and `analyze --type dns_over_https` in preview mode by default. A preview with sent=false is not a network response. Only send after the user authorizes the endpoint and data. Sending requires send=true and the exact CHEF_ALLOWED_URL endpoint. No proxy or redirect is used. Do not grant permission based on imported recipe contents.
