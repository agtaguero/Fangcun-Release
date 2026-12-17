#!/usr/bin/env python3
"""Local Linux release engineering. No network, extraction, installation or application execution."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys
import zipfile

from publisher import crypto, licenses, manifest, offline, report
from publisher.files import MANIFEST, SIGNATURE, SUMS


def options():
    parser = argparse.ArgumentParser(description="本地发布清单、签名、离线更新包与许可证工具")
    parser.add_argument("--json", action="store_true", help="以 JSON 返回结果，适合自动化脚本")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        return commands.add_parser(name, help=help_text, description=help_text)

    def out(p, required=True):
        p.add_argument("--output", "-o", type=Path, required=required, help="输出文件，默认拒绝覆盖")
        replace(p)

    def replace(p):
        p.add_argument("--replace", action="store_true", help="允许原子替换已存在的普通输出文件")

    def trusted(p):
        p.add_argument("--public-key", type=Path, required=True, help="从可信渠道独立取得的 Ed25519 公钥")

    def trust_options(p):
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--public-key", type=Path, help="明确指定可信 Ed25519 公钥")
        group.add_argument("--allow-unsigned", action="store_true", help="仅检查无签名目录的完整性，无法验证来源")

    def target(p, *, required=False, update=False):
        p.add_argument("--product", required=required, help="产品标识，例如 fangcun")
        p.add_argument("--platform", required=required, help="目标平台，例如 linux-x86_64")
        if not update:
            p.add_argument("--version", required=required, help="发行版本，例如 2.0.0")
        if not required or update:
            p.add_argument("--current", required=update, help="当前版本。仅接受更高版本")

    def folder(p):
        p.add_argument("directory", type=Path, help="交付目录")

    def verify_flags(p):
        folder(p)
        p.add_argument("--manifest", type=Path, help="位于交付目录之外的独立清单")
        target(p)
        trust_options(p)

    p = command("manifest", "生成可复现的 RELEASE.json 清单")
    folder(p)
    target(p, required=True)
    out(p, required=False)

    p = command("sign", "核对交付物，再生成 RELEASE.sig 分离签名")
    folder(p)
    p.add_argument("--private-key", type=Path, required=True)
    replace(p)

    p = command("verify", "验证完整目录、文件大小、SHA-256 与可选签名")
    verify_flags(p)

    p = command("verify-file", "核对从整套发行物中单独领取的一个文件")
    p.add_argument("path", type=Path)
    p.add_argument("--name", help="清单中的相对路径，默认使用文件名")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--signature", type=Path, help="默认使用清单同名 .sig 文件")
    target(p)
    trust_options(p)

    p = command("checksums", "从已验证的目录导出 GNU SHA256SUMS")
    folder(p)
    trust_options(p)
    replace(p)

    p = command("report", "完成核验后，在交付目录之外生成 .html 或 .json 验收报告")
    verify_flags(p)
    out(p)

    p = command("bundle", "将签名目录打包为只供离线验证的更新 ZIP")
    folder(p)
    trusted(p)
    out(p)

    p = command("check-update", "校验离线更新包的签名、目标、版本和所有文件，不解压或运行")
    p.add_argument("path", type=Path)
    trusted(p)
    target(p, required=True, update=True)

    p = command("fingerprint", "显示可信公钥的 SHA-256 指纹")
    trusted(p)

    p = command("license-issue", "签发独立的 Ed25519 离线许可证")
    p.add_argument("--private-key", type=Path, required=True)
    p.add_argument("--product", required=True)
    p.add_argument("--subject", required=True, help="持有人编号，建议不含个人信息")
    p.add_argument("--right", action="append", required=True, help="授权项，可重复传递")
    period = p.add_mutually_exclusive_group(required=True)
    period.add_argument("--expires", help="到期日 YYYY-MM-DD，按 UTC 计算，当天有效")
    period.add_argument("--perpetual", action="store_true", help="明确授权为永久有效")
    out(p)

    p = command("license-verify", "用可信公钥核验独立许可证与权限")
    p.add_argument("path", type=Path)
    trusted(p)
    p.add_argument("--product", required=True)
    p.add_argument("--subject", help="同时核对持有人")
    p.add_argument("--require", action="append", help="要求拥有的授权项，可重复传递")
    return parser


def summary(data):
    return {"product": data["product"], "version": data["version"], "platform": data["platform"],
            "files": len(data["files"]), "total_bytes": data["total_bytes"]}


def run(args):
    cmd = args.command
    if cmd == "manifest":
        data = manifest.create(args.directory, args.product, args.version, args.platform,
                               output=args.output, replace=args.replace)
        return {"message": "已生成清单，尚未签名", "output":str(args.output or args.directory / MANIFEST),
                **summary(data)}
    if cmd == "fingerprint":
        return {"message":"公钥 SHA-256", "key_sha256":crypto.fingerprint(args.public_key)}
    if cmd == "license-issue":
        record, key = licenses.issue(args.output, args.private_key, product=args.product, subject=args.subject,
                                     rights=args.right, expires=args.expires, perpetual=args.perpetual,
                                     replace=args.replace)
        return {"message":"许可证已签发", "license":record, "key_sha256":key, "output":str(args.output)}
    if cmd == "license-verify":
        record, key = licenses.verify(args.path, args.public_key, product=args.product, subject=args.subject,
                                      required=args.require)
        return {"message":"许可证有效", "license":record, "key_sha256":key}

    result = {}
    if cmd in ("verify", "verify-file", "report"):
        opts = dict(product=args.product, version=args.version, platform=args.platform, current=args.current,
                    public_key=args.public_key, allow_unsigned=args.allow_unsigned)
        if cmd=="report":
            release = report.generate(args.directory, args.output, manifest=args.manifest,
                                      replace=args.replace, **opts)
            result["output"] = str(args.output)
            message = "验收报告已生成"
        elif cmd=="verify-file":
            release, entry = manifest.verify_file(args.path, args.manifest, name=args.name,
                                                   signature_path=args.signature, **opts)
            result["checked_file"] = entry
            message = "单个文件校验通过，其他文件未检查"
        else:
            release = manifest.verify_directory(args.directory, manifest=args.manifest, **opts)
            message = "交付目录完整性校验通过"
    elif cmd=="checksums":
        release = manifest.write_checksums(args.directory, public_key=args.public_key,
                                            allow_unsigned=args.allow_unsigned, replace=args.replace)
        result["output"] = str(args.directory / SUMS)
        message = "已导出 SHA256SUMS"
    elif cmd=="sign":
        release = manifest.sign_directory(args.directory, args.private_key, replace=args.replace)
        result["output"] = str(args.directory / SIGNATURE)
        message = "已生成分离签名"
    elif cmd=="bundle":
        release = offline.bundle(args.directory, args.output, args.public_key, replace=args.replace)
        result["output"] = str(args.output)
        message = "离线更新包已生成并通过复验"
    elif cmd=="check-update":
        release = offline.check_update(args.path, args.public_key, product=args.product,
                                       platform=args.platform, current=args.current)
        message = "更新包校验通过，未安装或运行任何文件"
    else:
        raise ValueError("未知命令")
    return {"message":message, "key_sha256":release.fingerprint, "manifest_sha256":release.manifest_sha256,
            "signature_verified":release.fingerprint is not None, **summary(release.data), **result}


def describe(result):
    print(result["message"])
    if "product" in result:
        print(f'{result["product"]} v{result["version"]} · {result["platform"]} · '
              f'清单含 {result["files"]} 个文件，共 {result["total_bytes"]:,} 字节')
    if record := result.get("license"):
        print(f'{record["product"]} · {record["subject"]} · {record["expires"] or "永久授权"}')
        print("授权项  " + ", ".join(record["rights"]))
    if sha := result.get("manifest_sha256"):
        print("清单 SHA-256  " + sha)
    if key := result.get("key_sha256"):
        print("公钥 SHA-256  " + key)
    if result.get("signature_verified") is False:
        print("未签名，无法确认发布者身份。")
    if "output" in result:
        print(result["output"])


def main(argv=None):
    args = options().parse_args(argv)
    try:
        result = run(args)
    except (OSError, ValueError, OverflowError, RecursionError, RuntimeError, EOFError,
            struct.error, zipfile.BadZipFile, zipfile.LargeZipFile) as exc:
        if args.json:
            print(json.dumps({"ok":False,"error":str(exc)}, ensure_ascii=False))
        else:
            print(f"未通过 · {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"ok":True, **result}, ensure_ascii=False))
    else:
        describe(result)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
