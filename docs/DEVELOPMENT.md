# Fangcun-Release 开发指南

## 运行与测试

在 Linux 上准备 Python 3.10 或更高版本、OpenSSL 3、GNU `sha256sum` 和可用的 `/proc/self/fd`。无需安装 Python 依赖。以下命令从本仓库或解压后的源码包根目录运行。

```bash
python3 --version
openssl version
test -d /proc/self/fd
python3 release.py --help
python3 -m unittest discover -v
```

只调试某类场景时，可运行 `python3 -m unittest -v tests.test_release.BundleTests`，将类名换成 `ReleaseTests` 或 `LicenseTests` 即可切换测试范围。签名测试在临时目录中生成并清理一次性测试密钥，不需要生产私钥。

## 代码结构

| 入口或模块 | 职责 |
| --- | --- |
| `release.py` | 解析参数，调用业务模块，格式化文本或 JSON 结果。 |
| `publisher/files.py` | 逐层打开目录、检查普通文件与路径冲突、分块计算 SHA-256、原子写入。 |
| `publisher/manifest.py` | 生成和核验 `offline-release/v1` 清单，比较产品、平台和版本，导出校验文件。 |
| `publisher/crypto.py` | 通过 OpenSSL 3 执行 Ed25519 操作，检查密钥类型与私钥权限。 |
| `publisher/offline.py` | 构建固定布局的 ZIP，核对目录、文件头、签名与载荷，校验过程不解压。 |
| `publisher/licenses.py` | 签发并验证 `offline-license/v1`，检查 UTC 日期、产品、持有人与授权项。 |
| `publisher/report.py` | 将成功的目录验收结果写成 HTML 或 `offline-inspection/v1` JSON。 |
| `tests/test_release.py` | 单元测试、命令行回归测试与 OpenSSL 互操作测试。 |

## 修改时需要保留的行为

- **签名数据**　清单签名覆盖文件原始字节。许可证签名覆盖规范化的 `license` 对象。修改 JSON 序列化逻辑时分别检查两条路径，并为格式变更补充历史样例测试。
- **文件核验**　清单外文件、路径冲突、目录变化与签名错误均应中止验收。有签名时拒绝 `--allow-unsigned`。更新包只接受高于 `--current` 的目标版本。
- **调用约定**　`--json` 放在子命令前。成功、处理失败及参数错误的退出码依次为 0、1、2。参数错误由 argparse 输出到标准错误，调用端应先检查退出码。
- **测试数据**　优先使用测试临时目录和合成文件。仓库及发布包不得包含密钥、客户许可证、真实订单、环境配置或本地缓存。

## 从已提交的版本构建

在 Git 工作区运行以下命令。它们只归档 `HEAD` 中的内容。若当前正在修改版本号，请先确认目标提交的 `VERSION`。生成的源码 ZIP 可按 [README](../README.md) 解压运行。

```bash
version=$(git show HEAD:VERSION)
root="Fangcun-Release-$version"
output=$(mktemp -d)
git archive --format=zip --prefix="$root/" --output="$output/$root-source.zip" HEAD
(
  cd "$output" || exit 1
  sha256sum "$root-source.zip" > SHA256SUMS
  sha256sum --check SHA256SUMS
  python3 -m zipfile -e "$root-source.zip" .
  cd "$root" || exit 1
  python3 release.py --help
  python3 -m unittest discover -v
)
printf '构建目录 %s\n' "$output"
```

## 持续集成与正式发布

1. 从 `main` 建立短期功能或修复分支，以独立提交说明每次改动。提交前核对 `git diff --cached` 和文件清单，更新测试、[README](../README.md)、[路线图](ROADMAP.md) 与 [更新日志](../CHANGELOG.md)。
2. [CI](../.github/workflows/ci.yml) 在拉取请求、向 `main` 推送、手动触发或其他工作流调用时运行。Python 3.10 与 3.12 的测试都通过后才构建，随后从解压目录运行清单生成和核验。名为 `source` 的构建产物包含 ZIP 和 `SHA256SUMS`。
3. 发布时将根目录 `VERSION` 更新为三段版本号，例如 `1.0.0`，合入 `main` 后对相应提交打标签 `v1.0.0`。由 [发布工作流](../.github/workflows/release.yml) 复用 CI。标签版本与 `VERSION` 必须一致。
4. 在 [GitHub Releases](https://github.com/agtaguero/Fangcun-Release/releases) 核对新版本的源码包、校验文件和变更说明。保留历史标签与附件，修订内容以新版本发布。
