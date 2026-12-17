"""Release inventory and validation. Manifest bytes can be verified directly with OpenSSL."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from . import crypto
from .files import (
    MANIFEST, SIGNATURE, SUMS, MAX_FILES, MAX_MANIFEST, abs_path, artifact, exists, fields,
    inventory, member_name, outside, parse, pretty, read_limit, require, save, unique_names,
)

SCHEMA = "offline-release/v1"
PRODUCT = re.compile(r"[a-z][a-z0-9._-]{0,63}")
PLATFORM = re.compile(r"linux-[a-z0-9][a-z0-9_]{0,31}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")


def version_tuple(value):
    require(type(value) is str and VERSION.fullmatch(value), "版本号应为无前导零的三段数字，例如 2.0.0")
    return tuple(map(int, value.split(".")))


def check_product(value):
    require(type(value) is str and PRODUCT.fullmatch(value), "产品标识应从小写字母开始，最长 64 字符")


def check_target(data, product=None, version=None, platform=None, current=None):
    check_product(data["product"])
    actual = version_tuple(data["version"])
    target = data["platform"]
    require(type(target) is str and PLATFORM.fullmatch(target), "平台格式应为 linux-x86_64 等 Linux 标识")
    for key, expected in (("product", product), ("version", version), ("platform", platform)):
        if expected is not None:
            require(data[key] == expected, f"交付目标不匹配：{key}")
    if current is not None:
        require(actual > version_tuple(current), "更新版本必须高于当前版本，拒绝降级或重复安装")


def validate_manifest(raw):
    require(0 < len(raw) <= MAX_MANIFEST, "清单大小异常")
    data = parse(raw)
    fields(data, ("schema", "product", "version", "platform", "files", "total_bytes"))
    require(data["schema"] == SCHEMA, "未知的发布清单格式")
    check_target(data)
    items = data["files"]
    require(type(items) is list and 0 < len(items) <= MAX_FILES, "清单没有文件或数量超过上限")
    names, total = [], 0
    for item in items:
        fields(item, ("path", "bytes", "sha256"))
        names.append(member_name(item["path"]))
        require(type(item["bytes"]) is int and 0 <= item["bytes"] <= 2**63-1, "文件大小不正确")
        sha = item["sha256"]
        require(type(sha) is str and re.fullmatch(r"[a-f0-9]{64}", sha), "SHA-256 格式错误")
        total += item["bytes"]
    unique_names(names)
    require(names == sorted(names), "清单中的文件路径应按 Unicode 顺序排列")
    require(type(data["total_bytes"]) is int and data["total_bytes"] == total, "文件总字节数不匹配")
    return data


def scan(root, product, version, platform):
    root = Path(root)
    data = {"schema": SCHEMA, "product": product, "version": version, "platform": platform}
    check_target(data)
    initial = inventory(root)
    require(initial, "交付目录中没有普通文件")
    data["files"] = [artifact(root / name, name) for name in initial]
    data["total_bytes"] = sum(item["bytes"] for item in data["files"])
    require(inventory(root) == initial, "生成清单期间交付目录发生变化")
    return data


def create(root, product, version, platform, *, output=None, replace=False):
    root = Path(root)
    destination = Path(output) if output else root / MANIFEST
    if abs_path(destination) != abs_path(root / MANIFEST):
        outside(root, destination)
    data = scan(root, product, version, platform)
    raw = pretty(data)
    validate_manifest(raw)
    save(destination, raw, replace=replace)
    return data


@dataclass(frozen=True)
class Release:
    data: dict
    raw: bytes
    signature: bytes | None = None
    fingerprint: str | None = None

    @property
    def manifest_sha256(self):
        return hashlib.sha256(self.raw).hexdigest()

    def checksums(self, *, metadata=True):
        sums = {item["path"]:item["sha256"] for item in self.data["files"]}
        if metadata:
            sums[MANIFEST] = self.manifest_sha256
            if self.signature is not None:
                sums[SIGNATURE] = hashlib.sha256(self.signature).hexdigest()
        return "".join(f"{digest}  {name}\n" for name,digest in sorted(sums.items())).encode("utf-8")


def authenticate(raw, signature, public_key=None, *, allow_unsigned=False, **target):
    require((public_key is not None) != bool(allow_unsigned), "应明确指定可信公钥或 --allow-unsigned")
    fingerprint = None
    if public_key is None:
        require(signature is None, "发现签名文件，不能降级为未签名校验，请提供可信公钥")
    else:
        require(signature is not None, "缺少 RELEASE.sig，无法验证发布者")
        fingerprint = crypto.verify(raw, signature, public_key)
    data = validate_manifest(raw)
    check_target(data, **target)
    return Release(data, raw, signature, fingerprint)


def read_manifest(path, *, signature_path=None, public_key=None, allow_unsigned=False, **target):
    path = Path(path)
    require(not (signature_path and allow_unsigned), "无法同时指定签名和未签名模式")
    raw = read_limit(path, MAX_MANIFEST)
    proof = Path(signature_path) if signature_path else path.with_suffix(".sig")
    signature = read_limit(proof, 64) if exists(proof) else None
    return authenticate(raw, signature, public_key, allow_unsigned=allow_unsigned, **target)


def check_payload(root, release):
    before = inventory(root)
    expected = {i["path"]:i for i in release.data["files"]}
    missing = sorted(expected.keys()-before.keys())
    extra = sorted(before.keys()-expected.keys())
    require(not missing, f"缺失文件：{missing[:4]}")
    require(not extra, f"发现清单外文件：{extra[:4]}")
    for name, item in expected.items():
        require(item["bytes"] == before[name][2], f"大小不匹配：{name}")
        require(artifact(root / name, name) == item, f"SHA-256 不匹配：{name}")
    require(inventory(root) == before, "验证期间交付目录发生变化")


def verify_directory(root, *, manifest=None, public_key=None, allow_unsigned=False,
                     check_sums=True, **target):
    root = Path(root)
    path = Path(manifest) if manifest else root / MANIFEST
    if abs_path(path) != abs_path(root / MANIFEST):
        outside(root, path)
        require(not exists(root / MANIFEST) and not exists(root / SIGNATURE),
                "目录内已有清单或签名，请使用内部清单")
    if public_key is not None:
        outside(root, public_key)
    release = read_manifest(path, public_key=public_key, allow_unsigned=allow_unsigned, **target)
    check_payload(root, release)
    require(read_limit(path, MAX_MANIFEST) == release.raw, "验证期间清单发生变化")
    proof = path.with_suffix(".sig")
    require((read_limit(proof, 64) if exists(proof) else None) == release.signature, "验证期间签名发生变化")
    if check_sums and exists(root / SUMS):
        actual = read_limit(root / SUMS, MAX_MANIFEST)
        # Historic distributions have a payload-only GNU SHA256SUMS.
        require(actual in (release.checksums(), release.checksums(metadata=False)),
                "SHA256SUMS 与清单不符，请重新核验发布目录")
    return release


def sign_directory(root, private_key, *, replace=False):
    root = Path(root)
    outside(root, private_key)
    raw = read_limit(root / MANIFEST, MAX_MANIFEST)
    data = validate_manifest(raw)
    check_payload(root, Release(data, raw))
    signature, fingerprint = crypto.sign(raw, private_key)
    require(read_limit(root / MANIFEST, MAX_MANIFEST) == raw, "签名期间清单发生变化")
    save(root / SIGNATURE, signature, replace=replace)
    return Release(data, raw, signature, fingerprint)


def write_checksums(root, *, public_key=None, allow_unsigned=False, replace=False):
    release = verify_directory(root, public_key=public_key, allow_unsigned=allow_unsigned,
                               check_sums=False)
    save(Path(root) / SUMS, release.checksums(), replace=replace)
    return release


def verify_file(path, manifest, *, name=None, **options):
    """For recipients who received just one payload, not an entire release tree."""
    release = read_manifest(manifest, **options)
    member = member_name(name or Path(path).name)
    entry = next((item for item in release.data["files"] if item["path"] == member), None)
    require(entry is not None, "该文件未列入清单")
    require(artifact(path, member) == entry, "文件大小或 SHA-256 不匹配")
    return release, entry
