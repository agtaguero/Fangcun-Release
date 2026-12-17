# 参与 Fangcun-Release 的开发

请先查看[路线图](docs/ROADMAP.md)与[开发指南](docs/DEVELOPMENT.md)。从最新的 `main` 创建短期分支，如 `feat/import-preview`、`fix/empty-input` 或 `docs/getting-started`。每个提交只解决一个问题，用 `feat:`、`fix:`、`test:`、`docs:` 或 `ci:` 说明改动。

用虚构的最小样例补充测试，检查 `git diff --cached` 和文件清单后，再提交 Pull Request。请勿提交签名私钥、口令、真实授权文件、设备标识、客户清单与更新包。漏洞反馈见[安全说明](SECURITY.md)。

合并前核对 CI、兼容性、README、[更新日志](CHANGELOG.md)与路线图。主分支保持可运行，正式版本使用 `v主版本.次版本.修订号` 的附注标签。维护者按[发布流程](docs/RELEASING.md)归档制品与校验清单。
