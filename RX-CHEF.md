# rx-chef 源码迁移记录

以 [rx-chef 0.2.0-rc.2 的固定修订](https://github.com/MichaelWeissDEV/rx-chef/tree/0101130f1f8118a4f35e50ebf823cadaf77e4766) 为参照。此前 CyberChef 清单有 235 个名称未识别，与该版本按名称匹配到 209 项。首批迁移 95 项，第二批迁移 69 项，第三批从余下的 45 项中迁移 20 项。第四批从余下的 25 项接入 14 项。累计 198 项，余下 11 项加上未匹配的 26 项，共 37 项。详细记录见 [209 项评估](rx-chef-review.csv) 与 [508 项覆盖表](cyberchef-coverage.csv)。

## 如何读评估表

`rx_availability` 和 `rx_parity` 来自该版本的质量清单。209 项中有 198 项可用，11 项的可选功能未启用。上游标记 exact 的有 38 项、compatible 有 2 项、unknown 有 169 项。这些标记描述上游的自评。本地是否接入看 `chef_status`，本地配方参数顺序看 `chef_arg_order`。导入现有配方前仍需核对键值类型、单位、编码和输出格式。

| 项数 | 当前状态 |
| ---: | --- |
| 198 | 已接入本地注册表，有 Schema、示例和执行测试 |
| 2 | Citrix CTX1 凭据编码和解码未接入 |
| 9 | 排除密码分析、批量猜测和旧式凭据哈希等操作 |

## 依赖与实现方式

上游工作区要求 Rust 1.96，包含独立命令行、服务端等组件。本机 Windows 使用 Rust 1.101.0 验证，未测最低工具链版本。当前项目仅编译 [本地算法模块](src/operations/ported/mod.rs) 和 Cargo.lock 锁定的库。运行期间无需安装 rx-chef，也不调用它的服务、可执行文件或注册表。来源和修改记录见[第三方声明](THIRD_PARTY.md)。

- 二维码用 qrcode、rqrr 与现有 image，元数据用 lofty 和 kamadak-exif。BSON、AMF、plist 使用对应的格式库。
- Protobuf 使用 protobuf 与 protobuf-parse 的 Rust 解析器。提供 schema 时写入临时目录，读取首个消息定义。限 16 KiB，禁用 import，不要求安装 protoc。
- X.509 解析使用 x509-parser、x509-cert 与 DER 库。HMAC 和 Streebog 使用 RustCrypto 库。证书解析和 JWT 解码均不提供信任验证。
- 每个操作用独立的 Rust 参数类型声明默认值、枚举和数值范围，拒绝未知字段。参数按声明顺序交给提取的算法，依赖 serde_json 的 preserve_order。单步 CLI、配方、TUI 参数表单和 AI 查询共用同一份注册信息。改动字段顺序时同步检查 [契约样本](tests/ported/cases.json)。

## 第二批的执行约定

[第二至四批的 103 项操作契约](tests/ported/crypto.json)列出了操作名、上游名称、分类与配方参数顺序。CLI 增加 `crypto --action` 和 `generate --type`，其他操作继续使用原有分类。同一操作的 CLI、TUI 和配方使用相同的参数定义。

- `ops describe` 和 `ops example` 返回 `example.args`，这是示例专用的具名参数。传入错误密钥或省略必需参数时，实际执行可能失败。默认配方编译成功并不代表输入有效。
- AES 的 key、iv、gcm_tag 和关联数据可用文本、0x 或 hex: 前缀的十六进制、base64: 前缀的 Base64。默认 CBC，空 IV 会沿用上游的全零行为，只适合对照旧数据。AES-GCM 使用 12 字节 nonce 和 16 或 32 字节密钥，输出密文后附 16 字节标签。解密时可分开传标签或从末尾读取。示例只使用公开测试数据。
- AES Key Wrap 的默认 IV 是 8 个 0xa6 字节。SM4 的 key 和 iv 使用十六进制，支持 CBC、ECB、CFB、OFB、CTR、CBC/NoPadding 和 ECB/NoPadding。不同算法的 key 编码并不统一，先检查具体示例。二进制类型的输出即使内容是 Hex 文本，在 JSON 封装中仍会进行 Base64 编码。
- PBKDF2 和 EVP 派生要求显式 passphrase 和 salt，密钥位数为 8 的倍数。Argon2 必须传盐，memory_kib 上限 65536。Scrypt 的 N 必须是 2 的幂，N × r 不能超过 524288。Bcrypt 的 rounds 范围是 4 至 14。这些上限用于控制本地资源消耗。旧式哈希和密码算法仅用于互操作。
- SHA0、HAS-160、SNEFRU、ChaCha、Salsa20、XSalsa20 和 RC6 限定为标准轮数。SNEFRU 仅支持 256 位。RC6 仅提供 32 位字长、CBC 或 ECB 及 PKCS5 或 NoPadding。上游提供的部分参数组合未开放。
- HOTP 和 TOTP 使用 Base32 输入，输出包含密钥 URI。TOTP 增加可选的第五个参数 timestamp，单位为 Unix 秒，-1 读取当前时间。普通例子使用固定时间。示例标记 variable_output 说明该操作可能随时间或随机数改变。
- UUID 仅 v4。伪随机整数的 Raw 模式按字节输出，值域限 0 到 255。随机数、当前时间和打乱顺序的操作用输出格式、长度或范围测试。
- JavaScript Parser 只解析脚本，输入上限 4096 字节，并限制复杂表达式。SWC 选用 common 16、ast 17、parser 26，以兼容 ratatui 0.29 锁定的 unicode-width 0.2.0。AST 结构可能与浏览器实现不同。Avro 输入须为容器文件，最多 256 KiB 和 65536 条记录。复杂逻辑类型可能不支持。证书公钥提取接受 PEM 或 DER，输出 PEM 公钥。

### 签名、密钥格式与认证

- JWT Sign 和 Verify 仅提供 HS256、HS384、HS512。参数 signing_algorithm 默认为 HS256，验证时要求令牌头部与指定算法匹配。密钥按 UTF-8 字节计算，长度至少分别为 32、48、64。Verify 验证签名后输出 JSON 负载，调用方仍需检查时间、受众等声明。
- ECDSA 支持 P-256 和 secp256k1 的 SHA-256 签名与验证。生成密钥对限 P-256 PEM，输出包含私钥。公钥提取支持这两条曲线的 PKCS#8 私钥，输出 SPKI PEM。ECDSA 验证结果要读取文本，签名不匹配时为 `Verification Failure`。
- ECDSA Signature Conversion 单独转换 P1363 或 JWS 时接受总长度 64、96 或 132 字节。DER 不携带曲线名称，转固定宽度时按两个整数选择能容纳它们的最小标准宽度，每个整数为 32、48 或 66 字节。遇到已知曲线的签名，应核对转换结果的长度。
- Fernet 使用 RustCrypto 后端，密钥为 32 字节的 URL 安全 Base64 表示。SM2 使用 libsm，支持 sm2p256v1 的 C1C3C2 和 C1C2C3。密文以十六进制传递。两者的解密结果是字节。
- GOST 系列的分组算法仅支持 2015 版 Magma 和 Kuznyechik。上游用 Magma 代替 1989 版的做法会导致名称与算法不符，本地不开放该选项。sbox 和 key_meshing_mode 仅保留固定兼容参数。GOST Sign 计算消息认证码，Verify 输出 true 或 false。密钥包装需要单独传入 user_key_material。未对全部参数组合做第三方互操作认证。
- 随包示例中出现的密钥均为公开测试样本。ECDSA 示例用本地生成的临时测试密钥及 OpenSSL 签名验证跨实现兼容性。示例私钥不得用于实际通信。发布包无需安装 OpenSSL 或 rx-chef。

## 参数与兼容边界

- `jq` 只支持简单点路径，例如 `.items.0.name`。JPath 默认 `$`。模板只做简单字段替换。JavaScript、SQL 格式化与语法高亮均有范围限制。
- `lzstring_compress` 与 `lzstring_decompress` 要使用一致的 compression_format。可选 Standard、Base64、UTF16、EncodedURIComponent。Base64 是 LZString 的编码选项，配方示例见 [lzstring.json](skills/chef/examples/lzstring.json)。
- HMAC 的 key 支持普通文本、hex:、0x 和 base64: 前缀。uppercase 仅作用于十六进制输出。避免把实际密钥写入命令历史或共享配方。Generate all checksums 目前包括 Adler-32 与 Fletcher-8/16/32/64。
- Bech32 普通字节与见证程序有时能匹配相同的地址。默认优先还原通用字节。显式选择 Bitcoin scriptPubKey 时优先按见证程序处理。
- 图表输出 SVG。地图输出 HTML，打开时可能从 unpkg 与 OpenStreetMap 加载资源。对不可信内容先查看源码。
- 除引擎输出限制外，适配层另设输入限制。LZString 压缩最大 32 KiB，解压输入最大 256 KiB。部分图像操作限制宽高各 4096 像素、总计 4194304 像素。详细限制见适配模块。

## 第三批的执行约定

- `crypto --action` 提供 generate_rsa_key_pair、rsa_encrypt、rsa_decrypt、rsa_sign、rsa_verify。生成 2048 至 4096 位密钥，可输出 PEM、JSON 或私钥 DER。加密默认 OAEP，摘要和 MGF1 均为 SHA-256，另支持 RSAES-PKCS1-V1_5 以读取旧数据。未开放 RAW。签名用 PKCS#1 v1.5。验签输入为签名字节，message 用 Raw、Hex 或 Base64 指定。签名不符输出 Verification Failure。
- `convert --from jwk --to pem` 支持单个 JWK、数组和 JWKS，可读取 RSA、P-256 与 secp256k1。反向支持 RSA 公私钥与 RSA 证书，多个输入块按行输出。私钥转换会写出私密字段，生成的 PEM 未加密。
- `crypto --action` 还提供 generate_pgp_key_pair、pgp_encrypt、pgp_decrypt、pgp_encrypt_and_sign、pgp_decrypt_and_verify 和 pgp_verify。密钥用 ASCII Armor，生成器返回含 publicKey、privateKey 的 JSON。支持 RSA-2048、RSA-4096 和三种 NIST ECC 参数。只解密不验证发送者身份。验签使用内嵌签名，校验失败拒绝输出。使用 Sequoia 标准策略，GnuPG 2.5 的实验性 Tag 20 消息会被拒绝。已用独立 GnuPG 的 RFC 4880 加密包、签名包和签名加密包核对。
- `code --action` 支持 disassemble_x86 与 disassemble_arm，输入为最多 512 KiB 十六进制文本，允许空白。x86 支持 16/32/64 位，兼容模式仅 Full x86 architecture，起址按 CS × 16 + IP 计算。ARM 可选 Thumb 或 AArch64 和字节序。地址参数传整数。Capstone 可在无法识别的字节处停止。
- `image --action optical_character_recognition` 通过标准输入把灰度图交给本机 Tesseract，限 30 秒。默认 LSTM only，可选 Default、Legacy only、Legacy + LSTM，后两者需要相应语言数据。默认显示按词计算的平均置信度。`show_confidence=false` 仅返回文本。未随包分发引擎或模型。
- `hash --algorithm generate_all_hashes` 输出 29 个摘要和指纹，按位宽筛选时跳过 SSDEEP。`crypto --action lorenz` 和 `sigaba` 用于历史密码机演示。SIGABA 的转子接线和起始位使用字符串以保留前导零。该机把空格映射为 Z，把原始 Z 映射为 X。

- `hash --algorithm md6` 使用 md6 2.0.3 的静态 C 实现。size 为 1 至 512 位，levels 为 0 至 255，key 按 UTF-8 计最多 64 字节。默认 256 位、64 层、空密钥，返回向上取整到整字节的十六进制。

## 第四批的执行约定

以下 14 项共享[参数顺序与类型测试](tests/ported/crypto.json)。使用 `chef ops describe 操作名 --json` 查看参数名、默认值、选项和分类入口。使用 `chef ops example 操作名 --json` 执行本地示例。

| 分类 | 操作 | 主要参数和边界 |
|---|---|---|
| crypto --action | argon2_compare、bcrypt_compare | 以标准输入提供单个 UTF-8 值，分别传 encoded_hash 或 hash。返回 Match 或 No match，绝不回显输入。Argon2 的 m、t、p 上限为 65536、10、8。bcrypt cost 为 4 至 14，输入不超过 72 字节。 |
| crypto --action | ciphersaber2_encrypt、ciphersaber2_decrypt | key 支持文本、0x、hex: 或 base64: 编码，1 至 246 字节。rounds 为 1 至 1000，默认 20。密文前缀为随机的 10 字节 IV。仅供旧数据互操作，没有完整性验证。 |
| crypto --action | flask_session_decode、flask_session_sign、flask_session_verify | Decode 仅解析。Sign 和 Verify 需要应用自己的 key，salt 默认 cookie-session，algorithm 可选 sha1 或 sha256。支持 view_timestamp 的是 Decode 和 Verify。验签检查签名，不校验有效期，不恢复 Flask 特殊 Python 类型。支持读取压缩负载，解压上限 1 MiB。 |
| analyze --type | jsonata_query | 与 rx-chef 一样使用 jaq，支持点路径、索引、数组展开以及末尾的 length、keys、type 管道。空结果输出 null，多结果合并为数组。最多 10000 个结果，限制查询长度和嵌套，不运行任意脚本。 |
| analyze --type | yara_rules | rules 使用内联规则，禁止 include。可显示匹配内容、字节长度、元数据、次数、规则警告和 console 日志。调用本地 YARA-X 1.25.0，输入不超过 1 MiB。规则和输入写入独立临时目录，用后清理。扫描限 5 秒，进程限 10 秒。 |
| code --action | microsoft_script_decoder | 静态解析 Microsoft Script Encoder 标记，仅返回文本，不执行。 |
| convert --action | play_media | input_format 支持 Raw、Hex、Base64。沿用上游的媒体头识别和字节输出，不做完整解码或播放。 |
| time --action | sleep | time_ms 为 0 至 60000，默认 1000，等待后原样返回字节。 |
| analyze --type | http_request、dns_over_https | 保留原有参数顺序，末尾追加 send，默认 false。仅显式授权时联网。 |

### 网络边界

关闭发送时只返回预览，HTTP 操作按字节输出，因此 `--json` 中的 data 是 Base64。要在自有服务上发出请求，必须同时设置进程环境变量 `CHEF_ALLOWED_URL` 为完整服务 URL，并在参数中设置 `send=true`。DoH 使用追加查询参数之前的解析器地址授权。预览、示例和测试不会访问公共 DNS 或外部 HTTP 服务。

- HTTP 仅接受 HTTPS 或本机环回 HTTP。method 支持 GET、HEAD、POST、PUT、PATCH、DELETE、OPTIONS。headers 用换行分隔，禁止改写 Host 和传输控制头。mode 只保留上游默认枚举，原生客户端没有浏览器跨域策略。show_response_metadata 可在响应正文前附加状态码和响应头。
- DoH 仅接受 HTTPS 解析器和单个 ASCII 域名，使用 application/dns-json。request_type 支持 A、AAAA、CNAME、MX、NS、TXT、SOA、CAA。answer_data_only 只返回 Answer 中的 data。disable_dnssec_validation 映射到解析器的 cd 参数。
- 直连、无代理、不跟随重定向。请求超时 10 秒，响应正文上限 8 MiB。勿把令牌和应用密钥写入共享配方、日志或命令历史。

### 运行时

Windows 压缩包附带经过 SHA-256 核验的 `runtime/yr.exe`。从源码构建时保留项目内的同名文件，部署时复制 runtime 目录到可执行文件旁。其他平台可设置 `CHEF_YR` 为本地兼容的 YARA-X 可执行文件绝对路径。TUI 对网络、密码比较、扫描和延时操作暂停自动预览，按 F5 显式运行。

## 未接入项

[逐项清单](rx-chef-review.csv) 中剩余 11 个名称未注册。涉及 Bombe、Multiple Bombe、Colossus、四种批量尝试、LM Hash、NT Hash 及 Citrix CTX1 的两个操作。

## 验证

```powershell
cargo test --release --locked --offline -- --include-ignored
python tests/interop.py target/release/chef.exe
python tests/local_interop.py target/release/chef.exe
$names = (Get-Content tests/ported/crypto.json -Raw | ConvertFrom-Json).name
./tests/schema.ps1 -Chef ./target/release/chef.exe -Operation $names
```

上述命令需要已缓存的 Rust 依赖。独立脚本会检查分类命令、参数顺序、默认值、示例回放及 Schema 与运行时的一致性。配对操作另有往返属性测试。现有的 CyberChef 原始向量脚本覆盖另外八组操作，不能据此推断这 198 项与浏览器版完全等价。
