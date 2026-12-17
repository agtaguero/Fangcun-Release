# Fangcun-Release · 本地发布与离线授权工具

[下载 v1.0.0](https://github.com/agtaguero/Fangcun-Release/releases/tag/v1.0.0) · [更新日志](CHANGELOG.md) · [开发文档](docs/DEVELOPMENT.md) · [路线图](docs/ROADMAP.md) · [CI](https://github.com/agtaguero/Fangcun-Release/actions/workflows/ci.yml)

用于 Linux 桌面应用的交付验收。只使用 Python 标准库和系统 OpenSSL。可以在没有网络的机器上生成发布清单、核对文件、签发许可证，或验证独立的离线更新包。工具不会启动交付程序、解压安装、替换应用或联系服务器。

[方寸 1.1.0 交付清单示例](examples/fangcun-1.1.0.json) · [可打印验收报告](examples/fangcun-1.1.0.html) · [报告预览](examples/report-preview.png)

**信任边界**　未签名的清单可以发现文件损坏。如果有人同时替换文件和清单，单靠 SHA-256 无法确认发布者。需要确认来源时，应配置预先从可信渠道独立取得的公钥。项目不附带真实签名密钥。许可证功能独立运行，未接入某个具体应用的启动过程或付费功能。

## 1. 环境和快速上手

本工具的独立版本为 **v1.0.0**。以下示例中的 `1.1.0`、`2.0.0` 均为待验收产品的版本。工具与示例产品可分别升级。

需要 Linux、Python 3.10 或以上。签名、验签和许可证功能还需要 OpenSSL 3 及可用的 `/proc/self/fd`。无需安装第三方 Python 依赖。

从 [GitHub Releases](https://github.com/agtaguero/Fangcun-Release/releases) 下载同一版本的 `Fangcun-Release-1.0.0-source.zip` 和 `SHA256SUMS`，放在同一目录。先检查下载内容是否完整，再解压。已克隆本仓库时直接在仓库根目录运行 `python3 release.py --help`。

```bash
python3 --version
openssl version
sha256sum --check SHA256SUMS &&
  python3 -m zipfile -e Fangcun-Release-1.0.0-source.zip . &&
  cd Fangcun-Release-1.0.0 &&
  python3 release.py --help
```

### 用一个示例文件完成验收

下列命令在临时目录中创建一份说明文件，生成清单、校验文件与 HTML 报告。无需准备应用程序或密钥。实际交付时把 `DIST` 指向已备齐交付物的目录，确认其中没有密钥或业务数据。已有同名输出时默认中止，明确需要重新生成时给相应写入命令增加 `--replace`。

```bash
WORK=$(mktemp -d)
DIST="$WORK/v2.0.0"
mkdir "$DIST"
printf '%s\n' '方寸演示文件' > "$DIST/说明.txt"
python3 release.py manifest "$DIST" \
  --product fangcun --version 2.0.0 --platform linux-x86_64
python3 release.py checksums "$DIST" --allow-unsigned
python3 release.py verify "$DIST" \
  --product fangcun --version 2.0.0 --platform linux-x86_64 --allow-unsigned
python3 release.py report "$DIST" --allow-unsigned \
  --product fangcun --version 2.0.0 --platform linux-x86_64 \
  -o "$WORK/v2.0.0-report.html"
(cd "$DIST" && sha256sum --check SHA256SUMS)
```

- `RELEASE.json` 包含产品标识、三段数字版本、Linux 平台、每个文件的相对路径、字节数和 SHA-256，以及合计字节数。文件名排序固定，不记录绝对路径、主机名、时间戳或用户名，相同内容产生相同的清单字节。
- `SHA256SUMS` 兼容 GNU `sha256sum`，覆盖清单、全部交付文件以及存在的签名。目录核验时会核对已有校验文件，也接受仅列出交付文件的旧格式。
- `RELEASE.sig` 只由签名命令生成。工具不会把未签名输出标为已签名。普通核验必须明确选择 `--allow-unsigned` 或 `--public-key`。如果目录已有签名，工具拒绝退回无签名模式。
- 以上三个名称在目录根部保留，其余所有普通文件均须入清单。**报告和更新包务必输出到交付目录之外**，避免递归引用。报告扩展名可选 `.html` 或 `.json`。HTML 无脚本、无外部资源，可直接离线打开或打印。
- 增删或修改任何交付物后，请在新的发行目录重新生成清单、签名、校验文件与报告。不要依赖旧报告核验新文件。

### 用外置清单核验只读目录

仓库仅附带方寸 1.1.0 的清单和报告示例。若已单独取得该清单列出的 11 个原始文件（合计 235,945,920 字节），请将 `PREVIOUS` 改为它们所在的目录。以下命令不会向交付目录写入文件。

```bash
PREVIOUS=/path/to/fangcun-1.1.0
python3 release.py verify "$PREVIOUS" \
  --manifest examples/fangcun-1.1.0.json \
  --allow-unsigned --product fangcun --version 1.1.0 --platform linux-x86_64
```

其他只读目录可通过 `manifest ... --output /外部目录/产品.json` 生成独立清单，再用 `verify ... --manifest /外部目录/产品.json` 检查。目录已有内置清单或签名时，请直接使用内置版本，避免同时信任两份清单。

## 2. 正式签名与单文件交付

### 密钥由发布者管理

发布和许可证建议使用两组不同的 Ed25519 密钥。私钥应在独立、安全的签名机上由发布者创建并保管。工具只读取已有的 PKCS#8 PEM 私钥。私钥需归当前用户所有，权限通常为 `0600` 或 `0400`。加密私钥通过交互终端输入口令，不把口令写在命令行或配置文件。公钥格式为 SubjectPublicKeyInfo PEM。

以下变量仅表示操作者已有的密钥路径。请勿将私钥放进源码、发布目录、容器镜像、日志或客户压缩包。生产环境使用经过独立渠道核对的公钥，例如单独交付的可信介质或安装时固定的公钥。

```bash
RELEASE_PRIV=/secure/signing/release-private.pem
RELEASE_PUB=/trusted-publishers/release-public.pem
python3 release.py fingerprint --public-key "$RELEASE_PUB"
```

公钥指纹取 DER 格式 SubjectPublicKeyInfo 的 SHA-256。首次信任和更换公钥时，应重新核对指纹。不要使用刚下载的未验证压缩包内自带的公钥建立信任。

### 签名目录

沿用快速上手中的 `WORK` 和 `DIST`。在生成 `RELEASE.json` 后、生成最终 `SHA256SUMS` 前签名。已执行未签名示例时，给 `checksums` 增加 `--replace` 刷新校验文件。签名动作会重读所有文件，签名后再用导出的公钥复验。

```bash
python3 release.py sign "$DIST" --private-key "$RELEASE_PRIV"
python3 release.py checksums "$DIST" --public-key "$RELEASE_PUB" --replace
python3 release.py verify "$DIST" --public-key "$RELEASE_PUB" \
  --product fangcun --version 2.0.0 --platform linux-x86_64
```

`RELEASE.sig` 是对 `RELEASE.json` 原始字节的 64 字节 Ed25519 分离签名。修改清单的空白、换行或编码也会使验签失败。可用 OpenSSL 独立验证清单签名。验签后仍需核对实际交付物。

```bash
openssl pkeyutl -verify -rawin -pubin -inkey "$RELEASE_PUB" \
  -in "$DIST/RELEASE.json" -sigfile "$DIST/RELEASE.sig"
```

### 只交付一个 AppImage 或一个客户包

随目标文件一起交付 `RELEASE.json` 和 `RELEASE.sig`。客户机提前持有可信公钥即可核验目标文件，其他发行文件可以不在客户机上。

```bash
python3 release.py verify-file ./Fangcun-2.0.0-x86_64.AppImage \
  --manifest ./RELEASE.json --public-key "$RELEASE_PUB" \
  --product fangcun --platform linux-x86_64 --version 2.0.0
```

文件改名或在原始清单的子目录下时，增加 `--name` 指定清单中的相对路径。分离签名默认与清单同名、扩展名为 `.sig`。如需指定其他位置，使用 `--signature`。此命令只核对所选文件。

## 3. 离线更新包

需要签名目录和可信公钥。不接受未签名更新包，不会自动更新任何设备。建议只把需要发给客户的应用和说明放入专门的更新目录，再为该目录单独生成清单并签名。不要把销售素材、运营工具和密钥混入更新包。

```bash
python3 release.py bundle "$DIST" --public-key "$RELEASE_PUB" \
  --output "$WORK/fangcun-2.0.0.update.zip"
python3 release.py check-update "$WORK/fangcun-2.0.0.update.zip" \
  --public-key "$RELEASE_PUB" --product fangcun --platform linux-x86_64 --current 1.1.0
```

`bundle` 先验目录，再写入临时包，复验通过后才发布。`check-update` 校验可信签名、产品、平台、单调递增版本、ZIP 目录和文件头、文件大小及 SHA-256。`--current` 必须来自本机可信的已安装版本记录。相同或更低版本会被拒绝。当前版本的保存与实际替换由集成方管理。

为减少歧义，更新 ZIP 仅支持本工具生成的固定布局。前两个成员是清单和签名，其余为顺序固定的普通文件。使用存储模式，无压缩、无 ZIP64、无目录项、无自解压程序，整包上限为 2,000,000,000 字节。成员权限统一为 `0644`。工具不解压、不安装、不赋予执行权限。第三方客户 ZIP 或 AppImage 可作为普通交付文件，用 `verify-file` 核验其完整字节。

## 4. 独立离线许可证

使用独立的许可证签名私钥及预先信任的验签公钥。持有人建议使用订单编号。许可证是可读的 JSON，**签名不提供加密或保密性**。

```bash
LICENSE_PRIV=/secure/signing/license-private.pem
LICENSE_PUB=/trusted-publishers/license-public.pem

python3 release.py license-issue --private-key "$LICENSE_PRIV" \
  --product fangcun --subject order-2026-demo \
  --right export.pdf --right ocr --expires 2030-12-31 \
  --output ./order-2026-demo.license.json

python3 release.py license-verify ./order-2026-demo.license.json \
  --public-key "$LICENSE_PUB" --product fangcun \
  --subject order-2026-demo --require export.pdf --require ocr
```

- 永久许可将 `--expires 2030-12-31` 替换为 `--perpetual`。两者必须且只能选一个。按 UTC 日期判断有效期，签发日和到期日当天有效。过期、尚未生效、产品不符、权限不足、公钥错误或内容遭到篡改都会失败。
- 每张许可证使用随机编号。最多 64 个不重复的权限项，建议使用稳定的小写标识。签发时重复 `--right` 添加权限，核验时重复 `--require` 要求具备全部指定权限。
- 签名覆盖 `license` 对象的规范化 UTF-8 字节，按字段排序、保留 Unicode、无额外空格、末尾一个换行。`proof` 保存算法、公钥指纹和标准 Base64 签名。验签时拒绝重复 JSON 字段及未知结构。
- 离线许可证依赖本机时钟，无法单独防止系统时钟回拨、共享许可证或客户端被修改，也不支持离线撤销。工具不采集设备信息，不包含授权服务器，不会擅自禁用用户程序。是否把验签接入产品、哪些功能要求授权，由应用开发者决定。

## 5. 自动化与限制

下例使用快速上手中的未签名目录。目录签名后请将 `--allow-unsigned` 改为 `--public-key "$RELEASE_PUB"`。

```bash
python3 release.py --json verify "$DIST" \
  --allow-unsigned --product fangcun --platform linux-x86_64 --version 2.0.0
python3 -m unittest discover -v
```

- 命令成功返回 0，校验或读写失败返回 1，参数错误返回 2。`--json` 置于子命令之前。自动化流程必须检查进程退出码。失败时工具不会覆盖原有的成功报告，流水线请使用唯一的输出路径。
- 测试只在临时目录生成并清理测试密钥。覆盖 OpenSSL 互操作、签名篡改、错误密钥、过期与永久授权、重复字段、权限核对、额外和缺失文件、硬链接、符号链接、特殊文件、目录穿越、ZIP 损坏、重算 CRC 后的内容篡改和版本回退。
- 支持 1 至 8192 个普通文件，路径长度最多 512 UTF-8 字节，层级最多 32 层，要求 NFC 文件名和无大小写碰撞。拒绝符号链接、硬链接、管道、特殊文件、可疑密钥名称及明显 PEM 私钥头。空目录、权限、扩展属性和时间戳不纳入文件清单。
- 打包前务必人工确认交付范围。校验工具把已有压缩包视为普通文件，不递归扫描里面的依赖、代码或秘密。校验通过只说明内容符合清单，目标平台也是由发布者声明。兼容性、许可证合规、功能自检和安全审计仍需单独完成。
- 验收期间保持交付目录静止，用可信的本地工具及独立公钥复验。私钥、许可证和测试密钥均不要加入版本库。

## 项目维护

[开发指南](docs/DEVELOPMENT.md) · [路线图](docs/ROADMAP.md) · [贡献流程](CONTRIBUTING.md) · [安全反馈](SECURITY.md) · [发布流程](docs/RELEASING.md) · [更新日志](CHANGELOG.md)
