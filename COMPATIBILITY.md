# 支持范围与配方迁移

Rust 版现有 486 个操作，分 18 类。最初核对的 [CyberChef 分类清单](https://github.com/gchq/CyberChef/blob/master/src/core/config/Categories.json) 有 506 个去重名称，其中 469 个可以在本地以默认参数编译。再次拉取时上游增加了 To Base10 和 From Base10。当前 508 个名称中有 471 个通过本地默认参数检查，37 个无法识别。其余 15 个本地操作使用独立名称或提供额外功能。

[逐项对照 CSV](cyberchef-coverage.csv) 记录上游名称、分类、默认参数编译结果、本地名称、参数顺序、推荐分类命令 `cli` 和默认值 `local_defaults`。默认值列是本地 Schema 声明的 JSON 对象，未识别操作留空。DEFAULT_COMPILES 仅说明名称与空参数数组可通过预检。具体选项、默认值和输出仍需核实。PowerShell 7 可运行 `./tools/compare-upstream.ps1` 直连刷新，也可用 `-Categories PATH` 离线读取分类文件。

四批共 198 项的来源、依赖、参数边界见[迁移说明](RX-CHEF.md)和[逐项评估](rx-chef-review.csv)。默认参数通过检查仅表明配方可以编译，具体输入和输出还需按操作核对。

## 导入前检查

```powershell
chef recipe audit examples/decode.json --json
chef ops describe to_hex --json
chef recipe validate examples/decode.json --json
```

`audit` 读取 JSON 数组，逐步检查操作名、字段、位置参数和类型。禁用的步骤也会检查。报告中的 `ok` 表示完成了检查，`compatible` 表示所有步骤通过本地编译，`issues` 使用从 0 开始的步骤编号。每步报告首个错误。需要遇到错误即返回非零退出码的脚本可用 `validate`。两条命令都不会执行数据转换，也无法保证实际输入或输出与上游一致。

例如，配方中的 `{"op":"To Hex","args":["Colon",2]}` 对应命令行的 `chef to_hex abc --args '{"delimiter":"Colon","bytes_per_line":2}'`。操作名支持大小写和单词间空格的转换。更复杂的导出字段、多媒体操作和自定义字母表尚未完整支持。

## 本地操作清单

| 分类 | 数量 | 规范名 |
|---|---:|---|
| encoding | 70 | `to_base64`、`from_base64`、`to_hex`、`from_hex`、`utf8_decode`、`utf8_encode`、`to_base32`、`from_base32`、`url_encode`、`url_decode`、`to_html_entity`、`from_html_entity`、`escape_unicode_characters`、`unescape_unicode_characters`、`to_base45`、`from_base45`、`to_modhex`、`from_modhex`、`to_cobs`、`from_cobs`、`to_bcd`、`from_bcd`、`to_base58`、`from_base58`、`to_base10`、`from_base10`、`to_hexdump`、`from_hexdump`、`to_quoted_printable`、`from_quoted_printable`、`to_base62`、`from_base62`、`to_base85`、`from_base85`、`to_float`、`from_float`、`varint_encode`、`varint_decode`、`to_punycode`、`from_punycode`、`encode_text`、`decode_text`、`to_braille`、`from_braille`、`to_hex_content`、`from_hex_content`、`to_morse_code`、`from_morse_code`、`to_base92`、`from_base92`、`encode_netbios_name`、`decode_netbios_name`、`a1z26_cipher_encode`、`a1z26_cipher_decode`、`affine_cipher_decode`、`affine_cipher_encode`、`bacon_cipher_decode`、`bacon_cipher_encode`、`bifid_cipher_decode`、`bifid_cipher_encode`、`caesar_box_cipher`、`caret_m_decode`、`cetacean_cipher_decode`、`cetacean_cipher_encode`、`from_bech32`、`mime_decoding`、`rail_fence_cipher_decode`、`rail_fence_cipher_encode`、`text_integer_conversion`、`to_bech32` |
| text | 56 | `uppercase`、`lowercase`、`reverse`、`trim`、`normalise_unicode`、`escape_string`、`unescape_string`、`remove_whitespace`、`remove_null_bytes`、`swap_case`、`add_line_numbers`、`remove_line_numbers`、`sort`、`unique`、`head`、`tail`、`count_occurrences`、`find_replace`、`filter`、`split`、`wrap`、`remove_ansi_escape_codes`、`to_snake_case`、`to_camel_case`、`to_kebab_case`、`alternating_caps`、`set_union`、`set_intersection`、`set_difference`、`symmetric_difference`、`pad_lines`、`remove_diacritics`、`convert_to_nato_alphabet`、`convert_leet_speak`、`escape_smart_characters`、`cartesian_product`、`power_set`、`strip_html_tags`、`html_to_text`、`to_case_insensitive_regex`、`from_case_insensitive_regex`、`expand_alphabet_range`、`get_all_casings`、`unicode_text_format`、`rot13`、`rot47`、`atbash_cipher`、`substitute`、`defang_url`、`fang_url`、`defang_ip_addresses`、`diff`、`file_tree`、`fuzzy_match`、`rot8000`、`shuffle` |
| hash | 28 | `sha256`、`sha384`、`sha512`、`sha3_256`、`md2`、`md4`、`md5`、`sha1`、`sha2`、`sha3`、`sm3`、`keccak`、`shake`、`ripemd`、`whirlpool`、`blake2b`、`blake2s`、`blake3`、`hmac`、`streebog`、`cmac`、`sha0`、`snefru`、`has_160`、`gost_hash`、`bcrypt`、`generate_all_hashes`、`md6` |
| compression | 19 | `gzip`、`gunzip`、`zlib_deflate`、`zlib_inflate`、`raw_deflate`、`raw_inflate`、`bzip2_compress`、`bzip2_decompress`、`lz4_compress`、`lz4_decompress`、`lzma_compress`、`lzma_decompress`、`zip`、`unzip`、`tar`、`untar`、`lzstring_compress`、`lzstring_decompress`、`lznt1_decompress` |
| format | 50 | `json_format`、`json_minify`、`csv_to_json`、`json_to_csv`、`json_pointer`、`json_to_jsonl`、`jsonl_to_json`、`yaml_to_json`、`json_to_yaml`、`to_messagepack`、`from_messagepack`、`cbor_encode`、`cbor_decode`、`xml_beautify`、`xml_minify`、`json_to_tsv`、`tsv_to_json`、`pem_to_hex`、`hex_to_pem`、`object_identifier_to_hex`、`hex_to_object_identifier`、`parse_tlv`、`render_markdown`、`amf_decode`、`amf_encode`、`php_deserialize`、`php_serialize`、`rison_decode`、`rison_encode`、`to_table`、`jpath_expression`、`xpath_expression`、`template`、`bson_serialise`、`bson_deserialise`、`p_list_viewer`、`parse_asn1_hex_string`、`parse_x509_certificate`、`parse_x509_crl`、`parse_csr`、`protobuf_encode`、`protobuf_decode`、`jq`、`jwt_decode`、`public_key_from_certificate`、`avro_to_json`、`public_key_from_private_key`、`jwk_to_pem`、`pem_to_jwk`、`play_media` |
| numbers | 11 | `to_binary`、`from_binary`、`to_octal`、`from_octal`、`to_decimal`、`from_decimal`、`to_charcode`、`from_charcode`、`to_base`、`from_base`、`mod` |
| binary | 15 | `drop_bytes`、`take_bytes`、`swap_endianness`、`take_nth_bytes`、`drop_nth_bytes`、`bit_shift_left`、`bit_shift_right`、`rotate_left`、`rotate_right`、`or`、`and`、`add`、`sub`、`xor`、`not` |
| extract | 16 | `regular_expression`、`strings`、`extract_email_addresses`、`extract_urls`、`extract_ip_addresses`、`extract_mac_addresses`、`extract_dates`、`extract_domains`、`extract_file_paths`、`css_selector`、`extract_hashes`、`extract_exif`、`extract_files`、`extract_audio_metadata`、`extract_id3`、`extract_lsb` |
| datetime | 10 | `from_unix_timestamp`、`to_unix_timestamp`、`unix_timestamp_to_windows_filetime`、`windows_filetime_to_unix_timestamp`、`parse_objectid_timestamp`、`parse_datetime`、`translate_datetime_format`、`datetime_delta`、`get_time`、`sleep` |
| analysis | 48 | `detect_file_type`、`entropy`、`frequency_distribution`、`byte_length`、`inspect_bytes`、`levenshtein_distance`、`hamming_distance`、`chi_square`、`analyse_uuid`、`scan_for_embedded_files`、`line_statistics`、`sum`、`subtract`、`multiply`、`divide`、`mean`、`median`、`standard_deviation`、`parse_unix_file_permissions`、`parse_colour_code`、`haversine_distance`、`adler32_checksum`、`fletcher8_checksum`、`fletcher16_checksum`、`fletcher32_checksum`、`fletcher64_checksum`、`crc_checksum`、`tcp_ip_checksum`、`xor_checksum`、`luhn_checksum`、`murmurhash3`、`convert_coordinate_format`、`elf_info`、`index_of_coincidence`、`offset_checker`、`parity_bit`、`rake`、`xkcd_random_number`、`generate_de_bruijn_sequence`、`show_base64_offsets`、`generate_all_checksums`、`ctph`、`ssdeep`、`compare_ctph_hashes`、`compare_ssdeep_hashes`、`analyse_hash`、`jsonata_query`、`yara_rules` |
| flow | 10 | `fork`、`subsection`、`merge`、`register`、`label`、`jump`、`conditional_jump`、`return`、`comment`、`magic` |
| units | 5 | `convert_distance`、`convert_area`、`convert_mass`、`convert_speed`、`convert_data_units` |
| network | 28 | `strip_http_headers`、`dechunk_http_response`、`parse_ipv4_header`、`strip_ipv4_header`、`parse_udp`、`strip_udp_header`、`parse_tcp`、`strip_tcp_header`、`parse_ethernet_frame`、`parse_tls_record`、`parse_ipv6_address`、`parse_uri`、`format_mac_addresses`、`group_ip_addresses`、`change_ip_format`、`ipv6_transition_addresses`、`parse_ip_range`、`parse_ssh_host_key`、`parse_user_agent`、`ja3_fingerprint`、`ja3s_fingerprint`、`ja4_fingerprint`、`ja4server_fingerprint`、`hassh_client_fingerprint`、`hassh_server_fingerprint`、`show_on_map`、`http_request`、`dns_over_https` |
| image | 27 | `extract_rgba`、`generate_image`、`render_image`、`flip_image`、`rotate_image`、`invert_image`、`image_opacity`、`image_filter`、`image_brightness_contrast`、`image_hue_saturation_lightness`、`view_bit_plane`、`normalise_image`、`dither_image`、`crop_image`、`resize_image`、`contain_image`、`cover_image`、`blur_image`、`sharpen_image`、`convert_image_format`、`remove_exif`、`generate_qr_code`、`parse_qr_code`、`split_colour_channels`、`add_text_to_image`、`randomize_colour_palette`、`optical_character_recognition` |
| code | 12 | `css_beautify`、`css_minify`、`generic_code_beautify`、`sql_beautify`、`sql_minify`、`syntax_highlighter`、`javascript_beautify`、`javascript_minify`、`javascript_parser`、`disassemble_x86`、`disassemble_arm`、`microsoft_script_decoder` |
| chart | 4 | `heatmap_chart`、`hex_density_chart`、`scatter_chart`、`series_chart` |
| crypto | 72 | `aes_encrypt`、`aes_decrypt`、`aes_key_wrap`、`aes_key_unwrap`、`blowfish_encrypt`、`blowfish_decrypt`、`des_encrypt`、`des_decrypt`、`triple_des_encrypt`、`triple_des_decrypt`、`rc2_encrypt`、`rc2_decrypt`、`sm4_encrypt`、`sm4_decrypt`、`chacha`、`salsa20`、`xsalsa20`、`rabbit`、`derive_pbkdf2_key`、`derive_hkdf_key`、`derive_evp_key`、`generate_hotp`、`rc4`、`rc4_drop`、`xxtea_encrypt`、`xxtea_decrypt`、`argon2`、`bcrypt_parse`、`scrypt`、`enigma`、`typex`、`ecdsa_signature_conversion`、`rc6_encrypt`、`rc6_decrypt`、`generate_totp`、`ls47_encrypt`、`ls47_decrypt`、`jwt_sign`、`jwt_verify`、`fernet_encrypt`、`fernet_decrypt`、`generate_ecdsa_key_pair`、`ecdsa_sign`、`ecdsa_verify`、`gost_encrypt`、`gost_decrypt`、`gost_key_wrap`、`gost_key_unwrap`、`gost_sign`、`gost_verify`、`sm2_encrypt`、`sm2_decrypt`、`generate_rsa_key_pair`、`rsa_encrypt`、`rsa_decrypt`、`rsa_sign`、`rsa_verify`、`generate_pgp_key_pair`、`pgp_encrypt`、`pgp_decrypt`、`pgp_encrypt_and_sign`、`pgp_decrypt_and_verify`、`pgp_verify`、`lorenz`、`sigaba`、`argon2_compare`、`bcrypt_compare`、`ciphersaber2_decrypt`、`ciphersaber2_encrypt`、`flask_session_decode`、`flask_session_sign`、`flask_session_verify` |
| generate | 5 | `generate_uuid`、`generate_lorem_ipsum`、`numberwang`、`pseudo_random_integer_generator`、`pseudo_random_number_generator` |

## 上游向量与图像处理

[固定版本的上游测试目录](https://github.com/gchq/CyberChef/tree/d9209efb2b053bc12c28466ddc72dd780c01e5f5/tests/operations/tests) 提供 Base92、MOD、MurmurHash3、NetBIOS、Change IP format、Defang IP、Extract hashes、A1Z26 Cipher Decode 共 48 个用例。[回放脚本](tests/upstream_vectors.py) 比对 46 个成功输出和 2 个预期错误类别。其他操作的测试范围以本地测试为准。

- 图像类别的 26 个操作使用 `image --action`。支持 PNG、JPEG、BMP、GIF、WebP 栅格输入，动画只处理首帧。普通变换输出 PNG，转换格式可选 JPEG、PNG、BMP。render 返回内嵌 HTML。没有图形窗口、动画编辑或元数据保留保证。
- rotate 目前限 90 度的整数倍，正数逆时针。resize 保持比例时以宽度为准。crop 的自动裁切使用左上角像素作为背景。缩放核、亮度、抖动、锐化和颜色计算与上游 Jimp 存在差异。不要依赖文件字节完全一致。
- 字节运算的 key 可以是十六进制字符串，也能使用 `{"option":"UTF8","string":"abc"}` 形式。TUI 直接编辑十六进制，F4 可编辑完整位置参数。NetBIOS 名称编码最多 16 字节。Base92 拒绝非法字符和非规范尾部填充。
- MOD 的模数为非零有符号 64 位整数。输入按指定分隔符解析十进制和科学计数法，跳过非数字或指数绝对值超过 4096 的项。IPv4 格式转换按行读取，地址与域名匹配不依赖联网查询。URL 匹配和字符替换只覆盖常见模式。

## 摘要、报文和格式的迁移限制

- SHA2、SHA3 与 Keccak 默认输出 512 位。size 取字符串。SHAKE 的 bits 是 8 的倍数，范围 8 到 524280。BLAKE3 默认输出 16 字节。BLAKE2 支持指定的摘要长度及 Hex、Base64 输出。未实现自定义轮数、带密钥模式和全部上游参数。旧摘要仅供已有数据的兼容性校验。
- CRC 支持七种预设，默认 CRC-32/ISO-HDLC。Luhn 的 radix 可选 2 到 36 的偶数。具体位置顺序见各操作的 arg_order。
- network 仅分析本地数据。IPv4、UDP、TCP 解析器默认接收十六进制字符串，剥离头部的操作接收原始字节。报文详情用 JSON 文本表示，版式和字段与浏览器表格有差异。parse_tls_record 仅解析记录边界及头字段，保留不透明载荷。
- OID 操作使用值字节，不含 ASN.1 标签与长度。TLV 使用 1 到 8 字节的类型与长度字段，可选 BER 确定长度。CSS 选择器返回匹配元素的外层 HTML，输入限 4 MiB。Markdown 返回 HTML 源码，展示前应按不可信内容处理。

## 数据约定

- `to_base` 和 `from_base` 处理有符号 128 位整数，radix 范围 2 到 36，默认 16。二进制、八进制和十进制字节转换使用空格分隔。
- `normalise_unicode` 支持 NFC、NFD、NFKC、NFKD。文本行处理以 LF 为边界，排序按码点顺序，去重保留首次出现。字节截取可切开 UTF-8 字符。
- `regular_expression` 和 `filter` 使用 Rust regex 语法，不支持反向引用和环视。前者逐行输出非重叠匹配，后者保留命中行。提取器只扫描本地输入，URL 仅识别 HTTP 和 HTTPS。
- Unix 时间默认使用秒，可传 `{"unit":"Milliseconds"}`，日期使用 RFC 3339。FILETIME 转换以整秒为精度。
- `json_pointer` 返回紧凑 JSON，字符串保留引号。路径最多 128 层。JSONL 转数组时跳过空行，保留数字原文。
- `detect_file_type` 和 `inspect_bytes` 依据常见文件头和文本特征推断类型，无法验证文件完整性。熵以每字节的比特数计。加 `--json` 后，分析结果是 `output.data` 内的 JSON 字符串。需要直接读取对象时可省略该参数。

- 二进制、八进制和十进制字节操作接受 Space、Comma、Colon、Semicolon、Tab、Line、Null。二进制操作的第二个参数 bits 为 1 到 8，默认 8。
- Base10 的 Single integer 模式按小端字节序处理，保留数字宽度，输入最多 4096 字节。FIDO 模式每 7 字节一组。Base58 采用 Bitcoin 字母表，编码输入最多 16384 字节。
- YAML、CBOR 和 MessagePack 只转换能映射到 JSON 的数据。建议使用字符串键和有限数值。TSV 采用字符串行数组。XML 操作去除纯空白文本节点，不适用于依赖空白的混合内容或 DTD。
- chi_square 以 256 个等概率字节为基准。距离操作接受第二个字符串 other，也可输入两行。Hamming 统计不同的位数，Levenshtein 按 Unicode 标量计算。scan_for_embedded_files 返回常见文件头的偏移，不会提取文件。

## 新增参数与差异

- 统计操作使用有限的 64 位浮点数，支持 0x 前缀和小数。默认以空白、逗号、分号或竖线分割，非数字和非有限结果报错。standard_deviation 计算总体标准差。超大整数或高精度小数可能舍入。
- 集合操作默认用空行分组，逗号分隔成员，去重后按首次出现顺序输出。set_difference 保留仅第一组有的项目。symmetric_difference 保留出现在奇数个组的项目。
- 单位换算通过 `chef convert --action mass 2 --args '{"from":"kg","to":"g"}'` 调用。使用 `chef ops describe convert_mass` 查看枚举。面积使用 m2、km2 等符号，数据单位区分 MB 和 MiB。
- 十六进制转储支持 1 至 256 字节行宽。反向读取要求连续的八位偏移量和空格分隔的双位字节值。Quoted Printable 支持软换行和十六进制转义。
- 采样按从 0 开始的 start 计算，每 every 个字节取或丢一次。per_line 为 true 时在 LF 后重置。位移和循环移动按单个字节处理，bits 取值 0 到 8。
- extract_dates 提取有效的 YYYY-MM-DD 日期。extract_domains 只匹配本地文本中的 ASCII 域名，不解析 DNS。ObjectId 时间按 UTC 输出。颜色解析接受 RGB 或 RRGGBB，权限解析接受三位或四位八进制值。
- 配方中的操作名继续使用上表的规范名。CLI 入口和发现方式见 [README](README.md)。

## 压缩、字符集和时间操作

| 操作 | 参数和当前范围 |
|---|---|
| bzip2_compress / bzip2_decompress | block_size 为 1 至 9，work_factor 为 0 至 250。解压可启用 low_memory，单流模式拒绝尾随数据 |
| lz4_compress / lz4_decompress | LZ4 Frame 格式，不接收裸块 |
| lzma_compress / lzma_decompress | LZMA-Alone 格式，level 为 0 至 6。解压器设置 64 MiB 内存上限 |
| zip / tar | 单文件写入。filename 默认为 file.txt，只允许简单文件名，最多 100 字节。ZIP 支持 comment、Deflate 和 None (Store)。不支持加密归档 |
| unzip / untar | 按 member 精确选择成员，缺省返回第一个普通文件。仅返回内容，不创建目录、不自动展开全部成员。ZIP 默认验证成员长度，password 必须为空 |
| to_base62 / from_base62 | 支持 0-9A-Za-z 和 0-9a-zA-Z 字母表。编码输入最多 16384 字节，解码输入最多 22500 字节 |
| to_base85 / from_base85 | ASCII85 标准字母表 !-u，支持 z 零组缩写、可选分隔标记及过滤非字母表字符 |
| to_float / from_float | 大端或小端，4 字节单精度或 8 字节双精度，支持 6 种分隔符。拒绝非有限数 |
| varint_encode / varint_decode | 单个无符号整数，最多 128 位，解码只接收最短表示 |
| encode_text / decode_text | 默认 UTF-8。另支持 UTF-16LE、UTF-16BE、Windows-1252、Windows-1251、GBK、GB18030、Big5、Shift_JIS、EUC-KR、ISO-8859-1 和 ASCII。非法序列与不可表示字符会报错 |
| to_punycode / from_punycode | domain 为 false 时按 Punycode 字符串处理，为 true 时按国际化域名处理。无联网查询 |
| to_braille / from_braille | 六点 Braille ASCII，解码字母统一为大写 |
| to_hex_content / from_hex_content | 支持竖线包围的十六进制字节，编码可控制范围和空格 |
| strip_html_tags / html_to_text | 本地解析 HTML 片段，输入最多 4 MiB。后者忽略脚本、样式和模板，不执行脚本 |
| to_case_insensitive_regex / from_case_insensitive_regex | 仅处理 ASCII 字母和简单大小写字符对。复杂正则语法不保证等价 |
| power_set / cartesian_product / get_all_casings | 幂集最多 16 项，不输出空集。笛卡尔积最多 32 组、10 万个元组。大小写枚举最多 16 个字符 |
| parse_datetime / translate_datetime_format / datetime_delta | 预设 Custom 或 ISO 8601。默认 DD/MM/YYYY HH:mm:ss。支持 UTC、Z、GMT 和固定偏移，不提供地区时区、夏令时换算或全部 Moment 格式。日期解析返回 RFC 3339 文本，日期增减返回格式化文本 |
| haversine_distance | 输入纬度、经度、纬度、经度，以逗号分隔，输出球面距离，单位为米，地球半径取 6371000 米 |

## 流程控制

以下是[示例配方](skills/chef/examples/rows.json)的用法。文件每行一个对象，末尾不留空行。

```powershell
[IO.File]::WriteAllText((Join-Path $PWD 'rows.jsonl'), (@('{"id":7}','{"id":9}') -join [char]10))
chef recipe run skills/chef/examples/rows.json -i rows.jsonl --trace --json
chef tui -r skills/chef/examples/rows.json -i rows.jsonl
```

输出是 `7,9`。在 TUI 里按 Enter 可以编辑步骤参数。配方参数按下表顺序填入数组，在 CLI 使用命名对象。

| 操作 | 参数顺序 | 本地行为 |
|---|---|---|
| Fork | split_delimiter, merge_delimiter, ignore_errors | 默认按换行拆分和合并。支持反斜杠转义的换行、回车和制表符。空分隔符逐字节拆分 |
| Subsection | section, case_sensitive, global, ignore_errors | 转换正则匹配或第一个捕获组。空模式跳过分支 |
| Merge | merge_all | 默认结束全部嵌套分支，false 只结束内层。无 Merge 时处理到当前配方末尾 |
| Register | extractor, ignore_case, multiline, dot_all | 首次匹配的捕获组依次写入 $R0、$R1 等。可在后续字符串参数中引用。分支各自持有寄存器副本 |
| Label | name | 声明标签。请使用唯一、非空的名称 |
| Jump | label, max_jumps | 跳到目标标签后，默认最多回跳 10 次。找不到目标则继续 |
| Conditional Jump | pattern, invert, label, max_jumps | 非空正则命中时跳转。invert 反转匹配条件 |
| Return | 无 | 结束当前分支或顶层配方 |
| Comment | text | 记录说明，保持输入 |
| Magic | depth | 默认最多 3 层，上限 10。仅启发式尝试十六进制和 Base64 可打印文本解码，可能误判。没有上游的完整候选分析和语言选项 |

分支开启 ignore_errors 时，输入格式错误会保留原始片段。资源限制不会被忽略。最多嵌套 16 层，最多 1024 个寄存器，全局最多调度 100000 次步骤或分支。trace 按完成顺序记录，分支中的 step 是原配方的下标。meta.steps 统计实际执行次数，跳过的步骤不计，重复执行会重复计数。
