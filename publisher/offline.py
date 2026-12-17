"""Signed, self-contained update bundles. Validation never extracts or runs files."""
from __future__ import annotations

from pathlib import Path
import stat
import struct
import zipfile

from .files import (
    MAX_FILES, MAX_MANIFEST, MANIFEST, SIGNATURE, SUMS, atomic_output, hash_stream,
    member_name, outside, read_file, require, unique_names, abs_path,
)
from .manifest import authenticate, verify_directory

# A deliberately narrow ZIP profile: single-volume, non-ZIP64, stored files only.
# The limits also bound the number of objects zipfile creates from a hostile directory.
MAX_BUNDLE = 2_000_000_000
MAX_CENTRAL = 6 * 1024 * 1024
END = struct.Struct("<4s4H2LH")
LOCAL = struct.Struct("<4s5H3L2H")
CENTRAL = struct.Struct("<4s6H3L5H2L")
STAMP = (1980, 1, 1, 0, 0, 0)
ARCHIVE_MODE = (stat.S_IFREG | 0o644) << 16


def _entry(name):
    info = zipfile.ZipInfo(name, STAMP)
    info.create_system = 3
    info.external_attr = ARCHIVE_MODE
    info.compress_type = zipfile.ZIP_STORED
    return info


def _central(stream):
    length = stream.seek(0, 2)
    require(END.size <= length <= MAX_BUNDLE, "更新包大小超出限制")
    stream.seek(length-END.size)
    magic, disk, start_disk, local_count, count, size, offset, comment = END.unpack(stream.read(END.size))
    require(magic == b"PK\x05\x06" and disk == start_disk == comment == 0
            and local_count == count and 3 <= count <= MAX_FILES+2, "更新包尾部或条目数量不符合规范")
    require(offset + size + END.size == length and count*46 <= size <= MAX_CENTRAL,
            "ZIP 中央目录大小或偏移无效")
    return count, offset


def _check_headers(stream, archive, count, offset):
    entries = archive.infolist()
    require(len(entries) == count and archive.start_dir == offset and not archive.comment,
            "ZIP 中央目录记录异常")
    cursor = 0
    central = offset
    names = []
    for entry in entries:
        name = member_name(entry.orig_filename, metadata=True)
        require(name == entry.filename and name != SUMS, "更新包中有不支持的成员名")
        names.append(name)
        require(entry.create_system == 3 and entry.external_attr == ARCHIVE_MODE,
                f"拒绝符号链接、特殊文件或异常权限：{name}")
        require(entry.compress_type == zipfile.ZIP_STORED and entry.compress_size == entry.file_size
                and entry.flag_bits in (0, 0x800) and entry.date_time == STAMP
                and not entry.comment and not entry.extra, f"不支持该成员的编码或压缩方式：{name}")
        encoded = name.encode("utf-8")
        flags_expected = 0 if name.isascii() else 0x800
        require(entry.flag_bits == flags_expected, "文件名编码标记错误")
        expected = CENTRAL.pack(b"PK\x01\x02", (3 << 8) | 20, 20, flags_expected, 0, 0, 33,
                                entry.CRC, entry.file_size, entry.file_size, len(encoded),
                                0, 0, 0, 0, ARCHIVE_MODE, cursor)
        stream.seek(central)
        require(stream.read(CENTRAL.size) == expected and stream.read(len(encoded)) == encoded,
                "ZIP 中央目录存在非标准标记或文件名")
        central += CENTRAL.size + len(encoded)
        require(entry.header_offset == cursor, "本地文件头有重叠、间隙或隐藏数据")
        stream.seek(cursor)
        header = stream.read(LOCAL.size)
        require(len(header) == LOCAL.size, "本地文件头意外截断")
        magic, version, flags, method, clock, day, crc, packed, size, namelen, extra = LOCAL.unpack(header)
        require(magic == b"PK\x03\x04" and version == 20 and flags == entry.flag_bits and method == 0
                and clock == 0 and day == 33 and crc == entry.CRC and extra == 0
                and packed == size == entry.file_size and namelen == len(encoded)
                and stream.read(namelen) == encoded, "本地文件头与中央目录不一致")
        cursor += LOCAL.size + namelen + size
        require(cursor <= offset, "文件数据和中央目录重叠")
    require(cursor == offset and central + END.size == stream.seek(0, 2), "ZIP 存在清单之外的隐藏数据")
    unique_names(names)
    require(names[:2] == [MANIFEST, SIGNATURE], "更新包缺少开头的发布清单与签名")
    require(entries[0].file_size <= MAX_MANIFEST and entries[1].file_size == 64, "签名或清单大小异常")
    return names


def validate_stream(stream, public_key, *, product, platform, current=None):
    count, offset = _central(stream)
    with zipfile.ZipFile(stream, "r") as archive:
        names = _check_headers(stream, archive, count, offset)
        raw = archive.read(MANIFEST)
        signature = archive.read(SIGNATURE)
        release = authenticate(raw, signature, public_key, product=product, platform=platform, current=current)
        require(names[2:] == [item["path"] for item in release.data["files"]], "更新包文件列表与已签名清单不一致")
        for item in release.data["files"]:
            entry = archive.getinfo(item["path"])
            require(entry.file_size == item["bytes"], f"文件大小不匹配：{entry.filename}")
            with archive.open(entry) as src:
                size, hexdigest = hash_stream(src, max_bytes=item["bytes"])
            require((size, hexdigest) == (item["bytes"], item["sha256"]),
                    f"更新文件 SHA-256 不匹配：{entry.filename}")
    return release


def bundle(root, path, public_key, *, replace=False):
    root = Path(root)
    outside(root, path)
    require(abs_path(path) != abs_path(public_key), "更新包不能覆盖公钥")
    release = verify_directory(root, public_key=public_key)
    data = release.data
    require(data["total_bytes"] < MAX_BUNDLE, "文件总量超出更新包上限")
    with atomic_output(path, replace=replace) as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED, allowZip64=False) as archive:
            archive.writestr(_entry(MANIFEST), release.raw)
            archive.writestr(_entry(SIGNATURE), release.signature)
            for row in data["files"]:
                info = _entry(row["path"])
                info.file_size = row["bytes"]
                with read_file(root / row["path"]) as src, archive.open(info, "w") as dst:
                    size, checksum = hash_stream(src, output=dst, max_bytes=row["bytes"])
                require((size, checksum) == (row["bytes"], row["sha256"]),
                        f"打包期间交付物已变更：{row['path']}")
        # Verify the staged bytes before making the output visible.
        stream.flush()
        validate_stream(stream, public_key, product=data["product"], platform=data["platform"])
    return release


def check_update(path, public_key, *, product, platform, current):
    with read_file(path) as stream:
        return validate_stream(stream, public_key, product=product, platform=platform, current=current)
