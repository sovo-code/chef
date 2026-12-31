# Optional independent parity check with PowerShell 7.4+ after cargo build.
param([string]$Chef = (Join-Path $PSScriptRoot '../target/debug/chef'), [string[]]$Operation = @())
$cases = @{
    argon2_compare = @('{"encoded_hash":false}')
    bcrypt_compare = @('{"hash":10}')
    ciphersaber2_encrypt = @('{"key":"test","rounds":1}','{"rounds":1001}')
    ciphersaber2_decrypt = @('{"key":"asdfg","rounds":1}','{"rounds":0}')
    flask_session_decode = @('{"view_timestamp":true}','{"view_timestamp":"false"}')
    flask_session_verify = @('{"algorithm":"unknown"}')
    flask_session_sign = @('{"key":"sample","algorithm":"sha1"}','{"key":false}')
    play_media = @('{"input_format":"Raw"}','{"input_format":"other"}')
    sleep = @('{"time_ms":0}','{"time_ms":60001}','{"time_ms":-1}')
    jsonata_query = @('{"query":".items | length"}','{"query":123}')
    yara_rules = @('{"rules":"rule Local { condition: true }","show_counts":false}','{"show_metadata":1}')
    http_request = @('{"url":"https://example.invalid/","send":false}','{"method":"UNKNOWN"}','{"send":1}')
    dns_over_https = @('{"request_type":"AAAA","answer_data_only":true}','{"request_type":"unknown"}')
    md6 = @('{"size":129,"levels":0,"key":"abc"}','{"levels":256}','{"size":0}')
    generate_all_hashes = @('{"length_bits":"256","include_names":false}','{"length_bits":"bad"}')
    lorenz = @('{"wheel_pattern":"No Pattern"}','{"psi1_start":44}')
    sigaba = @('{"sigaba_mode":"Decrypt"}','{"sigaba_mode":"Invalid"}')
    generate_rsa_key_pair = @('{"rsa_key_length":2048,"output_format":"DER"}','{"rsa_key_length":512}')
    rsa_verify = @('{"message_format":"Unknown"}')
    rsa_sign = @('{"message_digest_algorithm":"Invalid"}')
    rsa_encrypt = @('{"encryption_scheme":"RAW"}')
    rsa_decrypt = @('{"key_password":false}')
    generate_pgp_key_pair = @('{"key_type":"ECC-384"}','{"key_type":"Invalid"}')
    pgp_encrypt = @('{"public_key_of_recipient":false}')
    pgp_decrypt = @('{"private_key_passphrase":45}')
    pgp_verify = @('{"public_key_of_signer":[]}')
    pgp_decrypt_and_verify = @('{"private_key_of_recipient":false}')
    pgp_encrypt_and_sign = @('{"private_key_of_signer":{}}')
    disassemble_x86 = @('{"offset_ip":4294967295,"bit_mode":"32"}','{"offset_ip":-1}','{"bit_mode":"8"}')
    disassemble_arm = @('{"show_instruction_position":false}','{"mode":"Unknown"}')
    optical_character_recognition = @('{"show_confidence":false}','{"ocr_engine_mode":"Unknown"}')
    sm4_encrypt = @('{"key":"0123456789abcdeffedcba9876543210","mode":"ECB"}','{"mode":"Unknown"}')
    ecdsa_signature_conversion = @('{"output_format":"P1363 HEX"}','{"output_format":1}')
    jwt_sign = @('{"signing_algorithm":"none"}','{"private_secret_key":12}')
    jwt_verify = @('{"signing_algorithm":"Other"}')
    ecdsa_sign = @('{"message_digest_algorithm":"unsupported"}')
    sm2_encrypt = @('{"curve":"unknown"}')
    gost_encrypt = @('{"key_meshing_mode":"unknown"}')
    generate_ecdsa_key_pair = @('{"elliptic_curve":"unsupported"}')
    aes_encrypt = @('{"key":"0123456789abcdef","iv":"0123456789abcdef","mode":"CBC"}','{"mode":"unknown"}')
    generate_uuid = @('{"version":"v4"}','{"version":"v9"}')
    generate_lorem_ipsum = @('{"length":3,"length_in":"Words"}','{"length":-1}')
    pseudo_random_integer_generator = @('{"number_of_integers":0}')
    bcrypt = @('{"rounds":3}')
    argon2 = @('{"memory_kib":999999999}')
    sha0 = @('{"rounds":80}','{"rounds":0}')
    javascript_parser = @('{"range_info":true}','{"include_tokens_array":"no"}')
    avro_to_json = @('{"force_valid_json":false}','{"force_valid_json":1}')
    hmac = @('{"hashing_function":"SHA-512","uppercase":true}','{"uppercase":1}')
    lzstring_compress = @('{"compression_format":"Base64"}','{"compression_format":"bad"}')
    generate_qr_code = @('{"module_size_px":2}','{"module_size_px":0}')
    jq = @('{"raw":true}','{"raw":"yes"}')
    protobuf_decode = @('{"show_types":true}','{"show_unknown_fields":0}')
    parse_asn1_hex_string = @('{"starting_index":-1}')
    streebog = @('{"digest_length":"512"}','{"digest_length":"0"}')
    heatmap_chart = @('{"number_of_vertical_bins":0}')
    rotate_image = @('{"degrees":-90}','{"degrees":45}')
    mod = @('{"modulus":3}','{"modulus":0}')
    generate_image = @('{"mode":"RGB","width":1,"scale":1}','{"scale":0}','{"width":8193}')
    image_brightness_contrast = @('{"brightness":-25}','{"contrast":101}')
    image_opacity = @('{"opacity":0}','{"opacity":130}')
    sharpen_image = @('{"amount":1.5}','{"radius":33}')
    resize_image = @('{"width":2,"height":1,"algorithm":"Nearest Neighbour"}','{"width":0}')
    flip_image = @('{"axis":"Vertical"}','{"axis":"Other"}')
    view_bit_plane = @('{"colour":"Alpha","bit":7}','{"bit":8}')
    convert_image_format = @('{"format":"BMP"}','{"quality":0}')
    xor = @('{"key":"ff"}','{"key":{"option":"Decimal","string":"1"}}','{"key":3}')
    encode_netbios_name = @('{"offset":240}','{"offset":241}')
    extract_hashes = @('{"length":0,"all_hashes":true}','{"display_total":true}')
    sha2 = @('{"size":"256"}','{"size":"42"}')
    shake = @('{"bits":128}','{"bits":15}')
    crc_checksum = @('{"algorithm":"bad"}')
    luhn_checksum = @('{"radix":16}','{"radix":3}')
    parse_udp = @('{"input_format":"bad"}')
    parse_tlv = @('{"type_size":0}')
    group_ip_addresses = @('{"subnet":33}')
    css_selector = @('{"selector":"p"}','{"selector":42}')
    bzip2_compress = @('{"block_size":1,"work_factor":0}','{"block_size":0}','{"work_factor":251}')
    bzip2_decompress = @('{"low_memory":true}','{"low_memory":0}')
    lzma_compress = @('{"level":0}','{"level":7}')
    zip = @('{"filename":"test.bin","method":"None (Store)"}','{"method":"bad"}','{"password":"x"}')
    unzip = @('{"member":"file.txt"}','{"verify":"yes"}')
    untar = @('{"member":"file.txt"}','{"member":false}')
    to_base62 = @('{"alphabet":"0-9a-zA-Z"}','{"alphabet":"abc"}')
    to_base85 = @('{"include_delimiter":true}','{"include_delimiter":1}')
    to_float = @('{"endianness":"Little Endian"}','{"size":"bad"}')
    to_punycode = @('{"domain":true}','{"domain":0}')
    encode_text = @('{"encoding":"GBK"}','{"encoding":"invalid"}')
    decode_text = @('{"encoding":"ASCII"}','{"encoding":"invalid"}')
    power_set = @('{"item_delimiter":";"}','{"item_delimiter":""}')
    convert_leet_speak = @('{"direction":"From Leet Speak"}','{"direction":"bad"}')
    datetime_delta = @('{"operation":"Subtract","hours":2}','{"seconds":-1}')
    sum = @('{"delimiter":"Comma"}','{"delimiter":"bogus"}')
    convert_mass = @('{"from":"kg","to":"g"}','{"from":"m"}')
    convert_speed = @('{"from":"m/s","to":"km/h"}','{"from":"kg"}')
    to_hexdump = @('{"width":8,"uppercase":true}','{"width":0}','{"width":257}')
    pad_lines = @('{"character":"."}','{"character":""}','{"character":"ab"}')
    take_nth_bytes = @('{"every":1}','{"every":0}')
    rotate_right = @('{"bits":8}','{"bits":9}')
    set_difference = @('{"item_delimiter":"|"}','{"item_delimiter":""}')
    to_base10 = @('{"format":"FIDO"}','{"format":"other"}')
    from_base10 = @('{"remove_non_alphabet":false}','{"remove_non_alphabet":0}')
    fork = @('{"split_delimiter":","}','{"ignore_errors":"yes"}')
    merge = @('{"merge_all":false}','{"merge_all":1}')
    conditional_jump = @('{"invert":true}','{"max_jumps":-1}')
    magic = @('{"depth":1}','{"depth":11}')
    xml_beautify = @('{"indent":4}','{"indent":17}')
    yaml_to_json = @('{"pretty":true}','{"pretty":1}')
    to_binary = @('{"delimiter":"Colon","bits":8}','{"bits":0}','{"bits":9}')
    from_binary = @('{"bits":4}','{"bits":10}')
    wrap = @('{"width":1}','{"width":0}')
    to_base = @('{"radix":16}','{"radix":37}','{"radix":1}')
    from_base = @('{"radix":36}','{"radix":0}')
    normalise_unicode = @('{"form":"NFKD"}','{"form":"unknown"}')
    swap_endianness = @('{"width":4}','{"width":0}')
    find_replace = @('{"find":"b","replacement":""}','{"find":""}')
    count_occurrences = @('{"needle":"two"}','{"needle":""}')
    json_pointer = @('{"pointer":"/a"}','{"pointer":true}')
    to_hex = @('{"bytes_per_line":2.0}', '{"bytes_per_line":1.5}', '{"bytes_per_line":18446744073709551616}', '{"delimiter":"Unknown"}', '{"delimiter":"None"}')
    from_hex = @('{"delimiter":"Auto"}','{"delimiter":"None"}')
    from_base64 = @('{"strict":true}','{"strict":false}','{"remove_non_alphabet":1}','{"remove_non_alphabet":true}')
    to_base64 = @('{"alphabet":"custom"}','{"alphabet":"A-Za-z0-9+/="}')
}
foreach ($op in @('head','tail','take_bytes','drop_bytes')) {
    $cases[$op] = @('{"count":0}','{"count":-1}')
}
foreach ($op in @('filter','regular_expression')) {
    $cases[$op] = @('{"pattern":"abc","ignore_case":true}','{"pattern":false}')
}
foreach ($op in @('from_unix_timestamp','to_unix_timestamp')) {
    $cases[$op] = @('{"unit":"Milliseconds"}','{"unit":"unknown"}')
}
foreach ($hash in @('sha256','sha384','sha512','sha3_256')) {
    $cases[$hash] = @('{"uppercase":true}','{"uppercase":"true"}')
}
$catalog = (& $Chef list --json | ConvertFrom-Json).operations
if ($Operation.Count) {
    foreach ($name in $Operation) {
        if ($name -notin $catalog) { throw "Unknown operation $name" }
    }
    $catalog = $Operation
}
$count = 0
foreach ($op in $catalog) {
    $schema = (& $Chef schema $op) -join "`n"
    # Avoid PowerShell converting RFC 3339 input into a local DateTime.
    $doc = [System.Text.Json.JsonDocument]::Parse([string](& $Chef describe $op --json))
    $example = $doc.RootElement.GetProperty('example')
    $exampleInput = $example.GetProperty('input').GetString()
    $sampleArgs = $example.GetProperty('args').GetRawText()
    $encoding = $example.GetProperty('encoding').GetString()
    $doc.Dispose()
    [byte[]]$sample = if ($encoding -eq 'hex') {
        [Convert]::FromHexString($exampleInput)
    } else {
        [Text.Encoding]::UTF8.GetBytes($exampleInput)
    }
    foreach ($raw in (@($sampleArgs,'{"unknown":1}','[]') + @($cases[$op] | Where-Object { $_ }))) {
        # The example for sum uses spaces. Match the selected delimiter.
        $payload = $sample
        if ($op -eq 'sum' -and $raw -eq '{"delimiter":"Comma"}') {
            $payload = [Text.Encoding]::UTF8.GetBytes('1,2,3')
        }
        $valid = Test-Json -Json $raw -Schema $schema -ErrorAction SilentlyContinue
        $inputFile = New-TemporaryFile
        try {
            [IO.File]::WriteAllBytes($inputFile.FullName,$payload)
            $response = & $Chef run $op -i $inputFile.FullName --args $raw --json | ConvertFrom-Json
        } finally { Remove-Item -LiteralPath $inputFile.FullName }
        if ($null -eq $response.ok -or $response.ok -ne $valid) {
            throw "$op $raw schema=$valid runtime=$($response.ok)"
        }
        $count++
    }
}
if (!$count) { throw 'No operations tested' }
Write-Output "$count schema comparisons passed"

$recipeSchema = (& $Chef schema recipe --max-steps 2) -join "`n"
if ($LASTEXITCODE) { throw "No recipe schema" }
$recipes = @(
    '[{"op":"Parse X.509 certificate"}]', '[{"op":"Parse ASN.1 hex string"}]',
    '[{"op":"Text-Integer Conversion"}]', '[{"op":"Caret/M-decode"}]',
    '[{"op":"LZString Compress","args":["Base64"]}]','[{"op":"LZString Compress","args":[false]}]',
    '[{"op":"MOD","args":[0]}]', '[{"op":"Rotate Image","args":[45]}]',
    '[{"op":"Image Brightness / Contrast","args":[-5,10]}]', '[{"op":"Image Hue/Saturation/Lightness"}]',
    '[{"op":"XOR","args":[{"option":"Hex","string":"ff"}]}]', '[{"op":"Flip Image","args":["Vertical"]}]',
    '[{"op":"TCP/IP Checksum"}]', '[{"op":"Fletcher-16 Checksum"}]', '[{"op":"SHA2","args":["256"]}]',
    '[{"op":"To Upper case"},{"op":"Find / Replace","args":["a","b"]}]',
    '[{"op":"JSON Beautify"}]', '[{"op":"Conditional Jump","args":["x",true,"done",3]}]',
    '[]', '{}', '[{}]', '[{"op":"unknown"}]', '[{"op":"to_hex","args":{}}]',
    '[{"op":"To Hex","args":["Space",2]}]', '[{"op":"  TO   HeX  ","args":["Colon"]}]',
    '[{"op":"to_hex","args":[2,"Space"]}]', '[{"op":"to_hex","args":["Space",0,1]}]',
    '[{"op":"from_base64","args":["A-Za-z0-9+/=",true,false]}]',
    '[{"op":"from_base64","args":["A-Za-z0-9+/=",false,true]}]',
    '[{"op":"utf8_encode","args":[1]}]', '[{"op":"To Hex","disabled":true}]','[{"op":"To Hex","disabled":1}]',
    '[{"op":"to_hex"},{"op":"From Hex"}]', '[{"op":"to_hex"},{"op":"From Hex"},{"op":"to_hex"}]'
)
foreach ($op in $catalog) {
    $recipes += '[{"op":"' + $op + '","args":[]}]'
    $recipes += '[{"op":"' + $op + '","args":[{}]}]'
}
$file = New-TemporaryFile
try {
    foreach ($raw in $recipes) {
        Set-Content -LiteralPath $file.FullName -Value $raw -Encoding utf8NoBOM
        $valid = Test-Json -Json $raw -Schema $recipeSchema -ErrorAction SilentlyContinue
        $result = & $Chef validate $file.FullName --max-steps 2 --json | ConvertFrom-Json
        if ($null -eq $result.ok -or $result.ok -ne $valid) {
            throw "$raw schema=$valid runtime=$($result.ok)"
        }
    }
} finally { Remove-Item -LiteralPath $file.FullName }
Write-Output "$($recipes.Count) recipe comparisons passed"
