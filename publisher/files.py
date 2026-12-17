"""Defensive local I/O. Linux directory file descriptors prevent symlink traversal."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import unicodedata

MANIFEST = "RELEASE.json"
SIGNATURE = "RELEASE.sig"
SUMS = "SHA256SUMS"
RESERVED = frozenset((MANIFEST, SIGNATURE, SUMS))
MAX_FILES = 8192
MAX_NAME = 512
MAX_MANIFEST = 8 * 1024 * 1024
BLOCK = 1024 * 1024
PRIVATE_HEADER = re.compile(rb"-----BEGIN [A-Z0-9 -]{0,36}PRIVATE KEY-----\r?\n")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


class Invalid(ValueError):
    """Expected failure of validation or a local precondition."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def abs_path(path):
    # Do not resolve symlinks, even for the last component.
    return Path(os.path.abspath(os.fspath(path)))


def outside(root, path):
    require(not abs_path(path).is_relative_to(abs_path(root)),
            f"文件应放在交付目录之外，避免混入交付物或循环引用：{path}")


def text_ok(value, limit):
    return (type(value) is str and 0 < len(value) <= limit and value.strip() == value
            and unicodedata.normalize("NFC", value) == value
            and all(unicodedata.category(c)[0] != "C" and c not in "\u2028\u2029" for c in value))


def member_name(name, *, metadata=False):
    require(text_ok(name, MAX_NAME) and len(name.encode("utf-8")) <= MAX_NAME, "不安全或过长的文件名")
    parts = name.split("/")
    require(len(parts) <= 32 and "\\" not in name and ":" not in name, f"不支持的路径：{name!r}")
    for part in parts:
        require(part not in ("", ".", "..") and part.strip() == part and not part.endswith(".")
                and len(part.encode("utf-8")) <= 255, f"危险路径：{name!r}")
        lower = part.casefold()
        require(lower not in {".env", ".git", ".ssh", ".gnupg", "id_rsa", "id_ed25519"}
                and not lower.startswith(".env.")
                and not lower.endswith((".key", ".p12", ".pfx", ".ppk", ".jks", ".keyring")),
                f"交付目录疑似包含密钥或私有配置：{name}")
    if parts[0].casefold() in {item.casefold() for item in RESERVED}:
        require(metadata and name in RESERVED, f"文件名为发布工具保留：{name}")
    return name


def unique_names(names):
    """Disallow duplicates, case collisions and file/directory shadowing."""
    files = set()
    dirs = {}
    for name in names:
        key = name.casefold()
        require(key not in files and key not in dirs, f"文件名冲突：{name}")
        files.add(key)
        segments = name.split("/")
        for index in range(1, len(segments)):
            part = "/".join(segments[:index])
            prefix = part.casefold()
            require(prefix not in files and dirs.setdefault(prefix, part) == part, f"目录名冲突：{name}")


@contextmanager
def directory(path):
    """Reject symlinks in any ancestor, including the user-supplied root."""
    absolute = Path(path).absolute()
    fd = os.open(absolute.anchor, DIRECTORY)
    try:
        for part in absolute.parts[1:]:
            try:
                other = os.open(part, DIRECTORY, dir_fd=fd)
            except OSError as exc:
                raise Invalid(f"目录不存在、不可读或含符号链接：{absolute}") from exc
            os.close(fd)
            fd = other
        yield fd
    finally:
        os.close(fd)


def regular(info, path):
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            f"拒绝符号链接、硬链接或特殊文件：{path}")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def read_file(path):
    path = Path(path)
    with directory(path.parent) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        regular(info, path)
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            require(identity(info) == identity(os.fstat(fd)), f"文件已变化：{path}")
            yield stream
            require(identity(info) == identity(os.fstat(fd))
                    == identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                    f"读取过程中文件发生变化：{path}")


def read_limit(path, length):
    with read_file(path) as stream:
        raw = stream.read(length + 1)
    require(len(raw) <= length, f"文件超过允许上限：{path}")
    return raw


def exists(path):
    path = Path(path)
    with directory(path.parent) as parent:
        try:
            regular(os.stat(path.name, dir_fd=parent, follow_symlinks=False), path)
        except FileNotFoundError:
            return False
    return True


@contextmanager
def atomic_output(path, *, replace=False):
    """No-clobber by default, even when two publication commands race."""
    path = Path(path)
    require(path.name not in ("", ".", ".."), "输出路径不正确")
    with directory(path.parent) as parent:
        if exists(path):
            require(replace, f"目标已存在：{path}。如需重写请明确添加 --replace")
        temporary = ".publish-" + secrets.token_hex(12)
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w+b") as stream:
                yield stream
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            else:
                os.link(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                os.unlink(temporary, dir_fd=parent)
            os.fsync(parent)
        finally:
            try:
                os.unlink(temporary, dir_fd=parent)
            except FileNotFoundError:
                pass


def save(path, raw, *, replace=False):
    with atomic_output(path, replace=replace) as stream:
        stream.write(raw)


def inventory(root):
    """Return regular files and their identities. Empty directories carry no data."""
    found = {}
    visited = 0

    def visit(fd, prefix):
        nonlocal visited
        with os.scandir(fd) as items:
            for item in items:
                visited += 1
                require(visited <= MAX_FILES * 2 + len(RESERVED), "目录条目太多")
                name = member_name(prefix + item.name, metadata=True)
                info = item.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    require(name not in RESERVED, f"保留名不能作为目录：{name}")
                    child = os.open(item.name, DIRECTORY, dir_fd=fd)
                    try:
                        visit(child, name + "/")
                    finally:
                        os.close(child)
                else:
                    regular(info, name)
                    if name not in RESERVED:
                        found[name] = identity(info)
                        require(len(found) <= MAX_FILES, "文件数量超过限制")

    with directory(root) as fd:
        visit(fd, "")
    unique_names(found)
    return dict(sorted(found.items()))


def hash_stream(stream, *, output=None, max_bytes=None):
    h = hashlib.sha256()
    count = 0
    previous = b""
    while block := stream.read(BLOCK):
        count += len(block)
        require(max_bytes is None or count <= max_bytes, "文件超过清单声明的大小")
        require(not PRIVATE_HEADER.search(previous + block), "交付物含有疑似 PEM 私钥，已停止")
        previous = block[-96:]
        h.update(block)
        if output is not None:
            output.write(block)
    return count, h.hexdigest()


def artifact(path, name):
    with read_file(path) as stream:
        size, sha256 = hash_stream(stream)
    return {"path": name, "bytes": size, "sha256": sha256}


def canonical(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def pretty(data):
    return (json.dumps(data, sort_keys=True, ensure_ascii=False,
                       indent=2, allow_nan=False) + "\n").encode("utf-8")


def parse(raw):
    def object_pairs(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "JSON 含重复字段")
            result[key] = value
        return result

    def reject_constant(_):
        raise Invalid("JSON 数值非法")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                          parse_constant=reject_constant)
    except (UnicodeError, json.JSONDecodeError, RecursionError, OverflowError) as exc:
        raise Invalid("JSON 格式错误或层级过深") from exc


def fields(obj, expected):
    require(type(obj) is dict and set(obj) == set(expected), "字段缺失或含未识别字段")
