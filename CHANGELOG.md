# Fangcun-Release 更新日志

本日志记录发布工具自身的变更。历史版本及对应源码包可在 [GitHub Releases](https://github.com/agtaguero/Fangcun-Release/releases) 查阅。

## [v1.0.0](https://github.com/agtaguero/Fangcun-Release/releases/tag/v1.0.0) · 首个独立版本

- 为 Linux 交付目录生成可复现的 `RELEASE.json` 和 GNU 兼容的 `SHA256SUMS`，支持整目录、外置清单和单文件核验。
- 通过 OpenSSL 3 进行 Ed25519 签名与验签，支持查看公钥指纹。已签名目录拒绝退回未签名校验。
- 验收后可导出 HTML 或 JSON 报告。随附方寸 1.1.0 的历史清单与报告示例。
- 提供离线更新包的生成和核验，检查 ZIP 结构、文件内容、产品、平台及版本递增。安装由集成方负责。
- 可签发及核验独立离线许可证，支持永久授权、按 UTC 日期到期以及多项权限检查。
- 通过 GitHub Actions 运行单元测试、打包源码、核验下载校验值并从解压目录运行命令行工具。
