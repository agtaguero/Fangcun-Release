# 版本发布

1. 对照[开发指南](DEVELOPMENT.md)运行测试，更新 `VERSION`、代码中的版本号、[更新日志](../CHANGELOG.md)和下载说明。检查第三方声明及示例仅含可公开内容。
2. 用 PR 合入 `main`。确认工作区干净，`git rev-parse HEAD` 与 `git rev-parse origin/main` 一致，检查 [CI](../.github/workflows/ci.yml) 在这次提交上成功。
3. 创建新的附注标签，推送前核对仓库和版本。已发布的标签与附件永久保留。

```bash
tag="v$(cat VERSION)"
git tag -a "$tag" -m "Fangcun-Release $tag" && git push origin "refs/tags/$tag"
```

## 发布附件

在通过 CI 的标签上显式启动 Release，工作流会复用 CI，核对标签、源码包的提交号以及附件摘要。可在本地运行下列命令。

```bash
gh workflow run release.yml --ref "v$(cat VERSION)"
```

[发布工作流](../.github/workflows/release.yml) 会先检查同名版本，先上传到草稿再公开。如果上传中断，检查草稿中的缺失文件和校验值。已公开的文件如有错误，通过新修订版本更正。

## 发布后

从 [Releases](https://github.com/agtaguero/Fangcun-Release/releases) 下载同版本全部附件，在下载目录运行 `sha256sum --strict -c SHA256SUMS`，再在干净环境按 README 操作。记录版本链接、主分支和标签对应的提交号、测试结果及已知限制。
