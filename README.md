# chef

Rust CLI 和 TUI，共 18 类 486 个操作。见[完整清单及上游参数差异](COMPATIBILITY.md)。在项目目录运行 `cargo build --release --locked`，Windows 可在 `target/release` 下找到 `chef.exe`。下文假定 chef 已在 PATH 中。

## 本地检查、JSON 查询与请求预览

第四批新增 14 个操作，仍使用分类参数。CLI、配方和 TUI 共享参数定义。Windows 发布包请保留 `runtime/yr.exe`，用于本地 YARA 扫描。需要使用其他版本时，可将 `CHEF_YR` 指向可信 yr 程序的绝对路径。

```powershell
chef analyze --type jsonata_query '{"items":[{"name":"Ada"},{"name":"Linus"}]}' --args '{"query":".items[].name"}'
chef analyze --type yara_rules Hello --args '{"rules":"rule Local { strings: $a = \"Hello\" condition: $a }"}'
chef analyze --type dns_over_https example.org --json
chef analyze --type http_request --args '{"url":"https://example.invalid/"}'
chef time --action sleep Hello --args '{"time_ms":20}'
chef ops example flask_session_verify --json
chef ops describe play_media --json
```

`jsonata_query` 支持有限的 jaq 路径表达式，不兼容完整 JSONata。`play_media` 校验文件头并返回字节，不启动播放器。HTTP 和 DNS 示例仅预览，不发送请求。网络、延时、YARA 扫描和单次密码校验在 TUI 中需要按 F5 运行。详细参数与授权方式见[第四批迁移说明](RX-CHEF.md#第四批的执行约定)。

## 密钥、图像和本地代码

第三批新增 20 个操作。TUI 搜索同名操作即可使用 Schema 表单。下面三条示例用公开测试数据，第三条输出原始字节的 Base64 表示。

```powershell
chef ops example rsa_verify --json
chef ops example jwk_to_pem --json
chef ops example pgp_decrypt_and_verify --json
chef convert --from pem --to jwk -i public.pem
chef code --action disassemble_x86 "90 c3"
chef code --action disassemble_arm "1eff2fe1"
chef hash --algorithm md6 abc --args '{"size":256,"levels":64}'
chef hash --algorithm generate_all_hashes abc --args '{"length_bits":"256"}'
chef image --action optical_character_recognition -i sample.png
```

OCR 需要本机 Tesseract 和 eng 语言包。Windows 默认检查 `C:\Program Files\Tesseract-OCR\tesseract.exe`，也可以通过环境变量 `CHEF_TESSERACT` 指定程序完整路径。其他操作无需安装 Tesseract。源码构建需 C 工具链、make 和 Perl，Windows 建议 Visual Studio C++、nmake 和 Strawberry Perl。发布包静态编入 OpenSSL 和 Capstone。

`rsa_verify` 只有返回 `Verified OK` 才表示验签成功。示例私钥仅供测试。密钥可能保存在命令历史、配方和输出中，避免粘贴到日志或共享会话。详见[格式和限制](RX-CHEF.md#第三批的执行约定)。

## 按任务选择命令

| 任务 | 命令示例 |
|---|---|
| 编码和解码 | `chef encode --format base64 hello` · `chef decode --format hex 4869` |
| 哈希 | `chef hash --algorithm sha256 abc --uppercase --json` |
| 压缩和解压 | `chef compress --format gzip -i note.txt -o note.gz` · `chef decompress --format gzip -i note.gz` |
| 文件转换 | `chef convert --from yaml --to json -i config.yaml` |
| 图像 | `chef image --action flip -i input.png -o flipped.png` |
| 文本 | `chef text --action uppercase hello` |
| 数据分析 | `chef analyze --type median "1,3,2"` |
| 提取 | `chef extract --type email -i notes.txt` |
| 时间 | `chef time --action from_unix_timestamp -1` |
| 任意注册操作 | `chef run --op inspect_bytes -i data.bin --json` |
| 多步处理 | `chef pipe "from_base64 | utf8_decode" SGVsbG8= --trace` |
| 查询、配方和编辑器 | `chef ops --help` · `chef recipe --help` · `chef tui` |

各分类的 `--help` 列出当前支持的参数值。TUI 左侧 About 面板显示所选操作的推荐命令。AI 可直接读取 `ops describe --json` 的 cli 字段。调用方仍需单独传入数据和参数。

```powershell
chef convert --action distance 2 --args '{"from":"km","to":"m"}'
chef convert --from csv --to tsv -i table.csv --trace
chef analyze --type sum '1,2,3' --args '{"delimiter":"Comma"}'
chef encode --format hexdump 'Hello' --args '{"width":8,"uppercase":true}'
chef run --op json_pointer '{"items":[42]}' --args '{"pointer":"/items/0"}'
chef recipe audit examples/decode.json --json
chef recipe validate examples/decode.json --json
'SGVsbG8=' | chef recipe run examples/decode.json --trace --json
```

结构化格式之间的转换通过 JSON 中转。用 `--trace` 查看每一步。`--args` 仅用于最后一步，多个步骤都要参数时使用配方。CSV 和 TSV 使用二维字符串数组，因此任意 YAML 对象不一定能转换成表格。哈希的 `--uppercase` 与 `--args` 互斥。

### 归档和编码示例

```powershell
chef compress --format zip -i notes.txt -o notes.zip --args '{"filename":"notes.txt"}'
chef decompress --format zip -i notes.zip --args '{"member":"notes.txt"}'
chef compress --format bzip2 -i records.csv -o records.csv.bz2
chef decompress --format lz4 -i sample.lz4 -o sample.bin
chef encode --format text '你好' --args '{"encoding":"GBK"}' -o greeting.gbk
chef decode --format text -i greeting.gbk --args '{"encoding":"GBK"}'
chef encode --format varint 300 --json
chef text --action remove_diacritics café
chef time --action datetime_delta '28/02/2024 00:00:00' --args '{"days":1}'
chef analyze --type haversine_distance '31.2304,121.4737,39.9042,116.4074'
```

ZIP 和 TAR 默认返回第一个普通文件的字节，指定 member 可读取其他文件。操作不会自动向归档中的路径写入数据。用 `-o` 指定输出文件会覆盖已有内容。压缩格式还包括 gzip、zlib、raw 和 lzma。LZMA 使用 .lzma 封装，不能直接读取 .xz。

在 TUI 中按 F2 切换到 compression 或 encoding，搜索 `unzip` 或 `encode_text` 并按 Enter 加入配方。用 Tab 移到配方区，Enter 编辑参数。选择字符集时用左右键，输入成员名时用 Ctrl+U 清空原值。F7 和 F8 可切换字节视图。

### 图像与字节操作

```powershell
chef image --help
chef image --action resize -i photo.jpg -o resized.png --args '{"width":320,"maintain_aspect_ratio":true}'
chef image --action format -i resized.png -o photo-small.jpg --args '{"format":"JPEG","quality":85}'
chef recipe run skills/chef/examples/pixels.json -i skills/chef/examples/pixels.hex --trace --json
chef encode --format base92 AB
chef convert --action xor ABC --args '{"key":"20"}' --json
chef text --action rot13 Hello
chef analyze --type change_ip_format 192.0.2.1 --args '{"output_format":"Hex"}'
```

[双像素配方](skills/chef/examples/pixels.json) 从 [RGB 样本](skills/chef/examples/pixels.hex) 生成一张红绿图，水平翻转后提取分量。预期结果是 `0,255,0,255,255,0,0,255`。变换默认写出 PNG，修改扩展名不会转换格式。用 format 选择 JPEG、PNG 或 BMP。render 输出内嵌图片的 HTML 文本。输入图像和中间画布单边最多 8192 像素，总计最多 8388608 像素。

TUI 按 F2 选择 image，输入 flip_image 后按 Enter 添加，Tab 进入配方，再按 Enter 编辑。左右键选择水平或垂直方向。Ctrl+U 清空数值后可输入负数或小数。搜索完全匹配的操作优先显示。图像字节用 Hex 视图查看。

### 摘要与本地报文

```powershell
chef hash --algorithm sha2 abc --args '{"size":"256","uppercase":true}' --json
chef analyze --type crc_checksum 123456789 --args '{"algorithm":"CRC-16/ARC"}'
chef encode --format morse_code SOS
chef convert --action object_identifier_to_hex 2.999.3
chef ops list --category network
chef analyze --type parse_udp 00351234000d000048656c6c6f --json
chef recipe run skills/chef/examples/udp-payload.json -i skills/chef/examples/udp.hex --trace --json
```

最后两条命令处理同一个本地 UDP 数据报。第一条查看报头和载荷，第二条按[配方](skills/chef/examples/udp-payload.json)将十六进制还原为字节、去掉 UDP 头、按 UTF-8 解码，得到 Hello。全程无需联网。

在 TUI 里按 F2 选 network，搜索 parse_udp，按 Enter 添加步骤。按 Tab 移到配方后按 Enter 编辑参数，左右键切换 Hex 和 Raw。输入示例中的十六进制字符串时保留 Hex。要查看支持的摘要长度，可在 hash 分类中添加 sha2 并编辑 size。


### 从 ZIP 中读取 GBK 表格

[配方示例](skills/chef/examples/zip-gbk-csv.json) 选中归档内的 data.csv，按 GBK 解码，再转换为 JSON 行数组。表头作为第一行保留。可以在 TUI 中改成员名和字符集。

```powershell
chef recipe run skills/chef/examples/zip-gbk-csv.json -i tables.zip --trace -o rows.json
chef tui -r skills/chef/examples/zip-gbk-csv.json -i tables.zip
```

### 旧命令迁移

保留的顶层快捷调用为 `sha256`、`sha384`、`sha512`、`sha3_256`、`to_hex`、`from_hex`、`to_base64`、`from_base64`、`gzip`、`gunzip`、`uppercase`、`lowercase`、`json_format` 和 `json_minify`。其他原先直接调用的操作改用对应分类或 `chef run --op NAME`。

位置参数形式 `chef run NAME`、`base64 encode/decode` 和 `hex encode/decode` 仍可用。原来的 list、categories、describe、example、search、schema 都移到 ops 下，旧入口仍兼容。原 bake 对应 recipe run，原 audit 和 validate 在 recipe 下同名。配方文件内继续使用注册名。

## 算法互操作与数据生成

第二批新增 69 项，仍按分类传入操作名。跨格式转换使用原有的 `--from` 和 `--to`。下面的命令可以在 PowerShell 中试用。

```powershell
chef generate --type uuid --json
chef generate --type lorem_ipsum --args '{"length":8,"length_in":"Words"}'
chef time --action get_time --args '{"granularity":"Seconds (s)"}'
chef code --action javascript_parser 'let x=42;' --args '{"range_info":true}' --json
chef convert --from avro --to json -i records.avro
chef convert --action public_key_from_certificate -i certificate.pem
chef ops list --category crypto --json
chef ops schema aes_encrypt --json
chef ops example aes_encrypt --json
chef ops example ecdsa_verify --json
chef ops schema jwt_verify --json
chef ops example fernet_decrypt --json
chef recipe run skills/chef/examples/aes-gcm-test.json -i skills/chef/examples/input.txt --trace --json
```

最后一条使用公开测试数据，解码、加密、解密后输出 `Hello`。示例密钥和固定 nonce 只用于验证。普通调用不会自动套用 `example.args`。需要复现实例时同时读取 `example.input`、`encoding` 和 `args`。若 `example.variable_output` 为 true，结果可能随时间、随机数或盐变化。

在 TUI 按 F2 切换到 crypto 或 generate，搜索操作名后回车添加。按 Tab 再回车打开参数表单，左右键选择枚举。配方文件、参数表单和命令历史可能保留明文参数，演示时请用测试数据。HOTP 和 TOTP 的输出 URI 含输入密钥，不能直接分享。旧算法用于读取历史数据和核对既有系统的输出。各项输入限制见[迁移说明](RX-CHEF.md)。

## 代码、图表和新格式

四批从 rx-chef 共提取 198 个操作的算法源码，由本地注册表统一提供参数、Schema、执行和追踪。见[依赖与兼容性评估](RX-CHEF.md)、[209 项逐项状态](rx-chef-review.csv)和[第三方声明](THIRD_PARTY.md)。

```powershell
chef code --action css_minify 'a { color: red }' --json
chef chart --type scatter -i points.csv -o plot.svg
chef image --action generate_qr_code Hello -o hello.png
chef image --action parse_qr_code -i hello.png --json
chef extract --type id3 -i song.mp3 --json
chef convert --action protobuf_encode --help
chef ops describe protobuf_decode --json
chef compress --format lzstring Hello --args '{"compression_format":"Base64"}'
chef recipe run skills/chef/examples/lzstring.json -i skills/chef/examples/input.txt --trace --json
```

散点图 CSV 首行可以用 `x,y`，后续每行一对数值。二维码默认输出 PNG。配方示例先解码输入文件，再用 LZString 压缩并解压，最终输出 `Hello`。命令行的 `--args` 使用具名对象，配方的参数数组按 `ops describe` 中的 `arg_order` 排列。

TUI 按 F2 切换到 chart，搜索 `scatter_chart`，回车添加。按 Tab 切到配方，再按回车打开参数表单，可修改点半径和颜色。SVG 用 Text 查看源码，PNG 用 Hex 查看字节。AI 调用示例见 [SKILL.md](skills/chef/SKILL.md)。

## 查找操作和试用示例

```powershell
chef ops categories
chef ops list --category compression
chef ops search 摘要 --json
chef ops search percent --category encoding
chef ops describe "To Hex"
chef ops example gunzip --json
```

分类包括 encoding、text、hash、compression、format、numbers、binary、extract、datetime、analysis、flow、units、network、image、code、chart、crypto 和 generate。搜索会匹配规范名称、英文描述、分类名和中英文标签。list 和 search 的 JSON 结果保留按注册顺序排列的名称数组。describe 返回分类、标签、参数 Schema、配方参数顺序 arg_order 和示例输入。example 直接执行内置样本，返回样本及实际结果。解压样本用十六进制表示输入，JSON 响应中的二进制输出统一采用 Base64。

## 交互式终端

在至少 78 列、20 行的交互终端中运行 `chef tui`。也可载入 Skill 附带的配方和样本。

```powershell
chef tui -r skills/chef/examples/decode.json -i skills/chef/examples/input.txt --save-recipe edited.json -o hello.txt
```

打开后自动显示 Hello。配方名旁的星号表示有未保存的配方更改。点击顶栏的 Help、分类、Run 或 Live 也能触发对应快捷键。

| 按键 | 操作 |
|---|---|
| Tab / F2 | 轮换搜索、配方、输入区 / 切换分类 |
| 搜索区输入关键词，↑↓，Enter | 筛选、选中并添加操作 |
| 配方区 ↑↓，j / k，Delete | 选中、下移或上移、删除步骤 |
| 配方区空格 | 禁用或重新启用当前步骤。禁用的步骤显示 OFF，位置和参数保持不变 |
| F1 | 查看快捷键与鼠标操作。再按 F1 或 Esc 关闭并返回原编辑位置 |
| 配方区 Enter | 从操作 Schema 打开参数表单。↑↓ 或 Tab 选择字段，←→ 切换枚举或调整数值，空格切换布尔值。数字和字符串可直接输入，Ctrl+U 清空，字符串支持 Ctrl+V 粘贴。固定值只读 |
| F4 | 在配方区打开原始 JSON 数组编辑器。示例 `["Colon",2]`。从表单切换到 JSON 时使用上次已应用的参数 |
| Enter / Esc | 在参数编辑器中校验并应用 / 放弃草稿。只有应用后才更新预览并加入历史 |
| Ctrl+Z / Ctrl+Y | 撤销 / 重做输入更改、增删步骤、排序与参数修改。最多保留 64 次更改，撤销后开始新编辑会清空重做记录 |
| 方向键、Home / End | 按可见字符移动、上下移动、跳到行首或行尾。Ctrl+Home / End 到全文首尾 |
| Shift + 移动键、Ctrl+A | 扩展选区、全选。也可用鼠标拖选或按住 Shift 点击 |
| Enter、Backspace、Delete | 插入换行、删除前一个或后一个字符。选中文字时直接替换或删除选区 |
| Ctrl+C / X / V、Ctrl+U | 输入区复制、剪切、粘贴、清空。多行粘贴可一次撤销 |
| F7 / F8 | 输入区与输出区分别轮换自动、Hex、Text 和 JSON 视图。也可点击面板标题 |
| Ctrl+B、PageUp / PageDown | 复制输出视图中的文本表示、翻动输出。视图不会修改原始数据 |
| F5 / F6 | 立即执行 / 切换自动预览。字节输出按十六进制显示 |
| Ctrl+N / F3 / F9 | 新建配方、打开配方、另存为。在文件对话框中输入路径或上下浏览目录和 JSON 文件，Enter 选择，Ctrl+U 清空路径，Ctrl+V 粘贴 |
| Ctrl+S / Ctrl+O | 保存当前配方（首次保存可指定路径） / 将原始输出写入 -o 指定的新文件 |
| Esc / Ctrl+Q | Esc 先取消对话框或选区，再退出。Ctrl+Q 请求退出 |

鼠标左键点击操作即可添加，点击步骤可选中，右键点击步骤可移除。滚轮切换列表选项。点击 Arguments 打开表单，点击枚举或布尔字段切换值，滚轮可调数值。点击输入区或搜索框可直接输入。

默认开启实时预览。停止编辑 180 毫秒后，后台按完整输入执行配方，同时最多运行一个预览任务。编辑会立即清除旧输出，已启动的计算会跑完，过期结果会被丢弃。关闭实时预览后使用 F5 手动执行。输入和输出仍受 CLI 限制。Ctrl+O 导出完整结果。

输入区支持最多 64 KiB 的 UTF-8 文本编辑。Hex 和 JSON 视图只读。自动视图将含 NUL 的输入显示为十六进制。更大的数据仍按完整内容执行，Hex 和 Text 预览前 64 KiB，JSON 视图和复制输出限 64 KiB 原始数据。非法 UTF-8 或 JSON 会给出提示。系统剪贴板需要桌面环境支持，部分终端可能会拦截快捷键。

保存配方只写步骤和参数，不包含输入和输出。Ctrl+S 优先使用启动时指定的 --save-recipe，否则使用当前打开的路径。新建、打开其他配方或退出时，如当前配方已修改，会询问是否放弃更改。覆盖目标文件也需按 Y 确认，N 或 Esc 取消。打开失败会保留当前配方。输入不会随配方切换而清除，历史记录只在本次会话中保留。

## AI Skill

[skills/chef/SKILL.md](skills/chef/SKILL.md) 包含选择操作、构造参数、验证配方和处理二进制输出的说明。示例文件随 Skill 目录分发。仓库中的 Skill 可按路径引用，未自动安装到用户级配置。运行 `cargo test --test cli skill_walkthrough` 可重放示例命令。

## 输入输出

转换命令默认读 stdin，也可以用 -i 读取文件。分类命令、pipe 和 run 也支持直接传文本。普通模式输出原始字节，不追加换行。错误写入 stderr，退出码为 1。二进制文件建议使用 -i 和 -o 避免 Shell 转码。

--json 模式下，转换和查询命令的 stdout 为单个 JSON 对象。检查 ok 判断成功与否。转换成功时，output.data 为字符串，二进制结果使用 Base64 表示。指定 -o 时结果直接覆盖目标文件，JSON 中只返回文件路径和统计信息。执行步骤失败时 error.step 从 0 开始。帮助与版本信息按文本显示。

## 配方范围

支持示例中的 JSON 数组，每步接受 op、可选的 args 数组与布尔字段 disabled。validate 检查结构、操作名、参数和步数，不读取输入数据。bake 在读入数据前执行相同检查。输入内容是否有效要到运行时才能确定。

例如 `[{"op":"From Hex","disabled":true},{"op":"uppercase"}]` 会直接处理原始文字。禁用步骤仍参与校验和步骤上限计算，执行和追踪跳过这些步骤。追踪与错误保留原配方下标，meta.steps 统计实际执行步数。全部禁用时原样输出输入字节。

| 操作 | 按顺序传入的参数和行为 |
|---|---|
| To Hex | 分隔符 Space（默认）、Colon 或 None，第二个参数为每行字节数，默认 0 表示不换行 |
| From Hex | 可省略或传 Auto，忽略 ASCII 空白和冒号 |
| To Base64 | 可省略或传标准字母表 `A-Za-z0-9+/=` |
| From Base64 | 标准字母表、过滤非字母表字符的布尔值、严格模式标志。默认只忽略空白，显式传 true 给第二个参数才过滤其他字符。第三个参数仅接受 false。仍要求合法填充 |
| utf8_decode | 将有效 UTF-8 字节标记为文本，非法序列返回 INVALID_INPUT |
| utf8_encode | 校验 UTF-8 并输出原始字节，JSON 模式下字节以 Base64 表示 |
| to_base32 / from_base32 | RFC 4648 大写字母表，使用标准填充，解码忽略 ASCII 空白 |
| url_encode / url_decode | 按字节编解码 URI 组件，保留字母、数字和 `-._~`，空格写为 %20，解码保留字面加号，非法转义报错 |
| uppercase / lowercase | Unicode 大小写转换，要求有效 UTF-8，不按地区调整 |
| reverse / trim | 按 Unicode 标量值反转，组合字符可能拆开。trim 删除两端 Unicode 空白 |
| sha256 / sha384 / sha512 / sha3_256 | 对原始字节计算摘要。唯一可选参数 uppercase 为布尔值，默认 false，输出小写十六进制文本 |
| gzip / gunzip | 默认压缩级别，解压支持连续 gzip 成员，检查流完整性 |
| zlib_deflate / zlib_inflate | 带 zlib 封装，解压只接受一个完整流，拒绝尾随数据 |
| json_format / json_minify | 校验 JSON 后仅调整字符串外的空白，保留键顺序、重复键、数字写法和转义。格式化使用两空格缩进 |
| csv_to_json / json_to_csv | UTF-8 逗号分隔文本与二维字符串数组互转。首行保留为数据，要求等宽且每行至少一列。读取 CSV 时跳过空行，输出使用 CRLF |

兼容部分 CyberChef 配方。省略参数时使用默认值，参数顺序以 ops describe 的 arg_order 为准。操作名可用空格代替下划线，忽略 ASCII 大小写。CSV 中形如公式的字符串按原文保留。

### 跨类别配方

[table-digest.json](examples/table-digest.json) 对经过 gzip 压缩和 Base32 编码的 CSV 数据先解码、解压，再转成紧凑 JSON，最后生成大写 SHA-256 摘要。摘要对应转换后的 JSON 字节。以下 PowerShell 命令用同一张表比较两条路径。

```powershell
@('a,b','1,2') | Set-Content -Encoding utf8NoBOM table.csv
cargo run -- pipe 'gzip | to_base32' -i table.csv -o table.b32
cargo run -- recipe run examples/table-digest.json -i table.b32 --trace --json
cargo run -- pipe 'csv_to_json | sha256 | uppercase' -i table.csv --json
```

### 操作覆盖检查

`cargo test --test operations` 对每个操作运行固定向量、错误参数、输出边界与属性测试。新增操作需要同步扩充测试覆盖清单。设置 `$env:PROPTEST_CASES='1024'` 可在 PowerShell 中增加随机样本量。执行 `cargo build` 后，运行 `python tests/interop.py` 用 Python 标准库独立检查本批 20 个操作，再运行 `./tests/schema.ps1` 对照参数及配方校验结果。Python 只用于交叉验证。

## 资源限制

默认输入和每步输出各限 64 MiB，最多 128 步。用 --max-input、--max-output（字节）和 --max-steps 调整。配方文件上限为 1 MiB。超限返回 LIMIT_EXCEEDED，转换成功后才写目标文件。所有步骤都在内存中执行，输出限制按原始字节计算，不包含 JSON 包装或传输编码开销，也不限制进程总内存和耗时。

## 上游测试向量

运行 `python tests/upstream_vectors.py target/release/chef.exe --fetch` 可直连下载固定版本的 8 组上游测试文件并回放。缓存后去掉 `--fetch` 即可离线重复执行。脚本只读取字面量，将配方交给本地二进制，逐项比对输出。两个预期异常按本地错误码检查。

## 测试驱动开发

新增行为先在 tests/cli.rs 写用例，运行 cargo test --test cli 并确认失败原因。实现后执行 cargo test、cargo fmt --check 和 cargo clippy --all-targets -- -D warnings。


## 操作注册与命名参数

以下示例适用于 PowerShell 7.4+。先用 schema 查看参数，再通过 run --args 传入 JSON 对象。

```powershell
cargo run -- ops schema to_hex
cargo run -- ops schema to_hex --json
cargo run -- run --op to_hex abc --args '{"delimiter":"Colon","bytes_per_line":2}' --json
```

schema 默认输出可直接交给校验器的 JSON Schema Draft 2020-12 文档。加 --json 后返回包含 ok、name 和 schema 的对象。describe 的 args 取自同一份 Schema 的 properties。Schema 描述单个操作的命名参数。配方中的 args 仍使用按声明顺序排列的数组，例如 `["Colon",2]`。未知字段、未支持的枚举和不合规的数值会在读取数据前返回 INVALID_ARGUMENT。

新增操作时，在 src/operations.rs 定义带 Deserialize、Serialize 和 JsonSchema 的参数结构体，用 serde(deny_unknown_fields) 拒绝多余参数，按需设置默认值。实现 Operation::apply 并检查输出上限。最后通过 inventory::submit! 提交 Registration::new，指定规范名称、排序值、输入和输出类型。注册在编译时链接，重复名称会在首次访问注册表时被拒绝。字段顺序决定配方参数位置，修改顺序时需检查旧配方兼容性。

使用 cargo test 运行引擎和 CLI 测试。另可在 cargo build 后运行 `./tests/schema.ps1`，通过 PowerShell Test-Json 独立对照 Schema 与 CLI 的参数校验结果。


## 整份配方的 Schema

`chef recipe schema` 导出 Draft 2020-12 文档。使用 `--json` 获取包含 schema 的响应对象。每个已注册操作对应一个 oneOf 分支，按字段声明顺序生成 args 的 prefixItems。操作名支持下划线或空白分隔和 ASCII 大小写混用。默认接受 1 至 128 步，使用 `--max-steps` 可按实际运行配置生成文档。文件的 1 MiB 限制、输入是否合法以及运行时资源消耗仍由 CLI 检查。

默认文档见 [recipe.schema.json](schemas/recipe.schema.json)。新增操作或调整参数后，用 PowerShell 7.4+ 更新并验证。

```powershell
cargo build
./target/debug/chef.exe schema recipe > schemas/recipe.schema.json
cargo test
./tests/schema.ps1
```

## 查看执行过程

```powershell
'SGVsbG8=' | cargo run -- recipe run examples/decode.json --trace
'SGVsbG8=' | cargo run -- pipe 'from_base64 | to_hex' --trace --json
```

普通模式将追踪信息写入 stderr，stdout 仍为原始结果。JSON 模式把 trace 数组放在响应顶层，每步包含从 0 开始的 step、操作名、声明的输入输出类型、实际字节数、耗时 elapsed_ns 和成功标记 ok。耗时仅计操作执行。失败步骤带 error_code，output_bytes 为 null，后续步骤不执行。追踪条目不保存载荷或参数。配方预检失败时没有执行记录。关闭追踪时不采集时间，也不增加响应字段。

## 属性测试和性能测试

`cargo test --lib properties` 运行配方注册检查和 proptest 属性测试，覆盖二进制链式往返、追踪一致性、Unicode 往返及输出上限。可通过环境变量 PROPTEST_CASES 调整每条属性的样本数。使用 `cargo bench --bench engine` 运行 Criterion 基准，见[本机基准记录](benches/BASELINE.md)。
