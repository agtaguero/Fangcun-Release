"""OpenSSL 3 Ed25519 adapter. Files are opened without following links."""
from __future__ import annotations

from contextlib import contextmanager
import getpass
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .files import Invalid, read_file, require

# RFC 8410 SubjectPublicKeyInfo, Ed25519 with a 32-byte public key.
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def run_openssl(args, *, stdin=b"", fds=()):
    try:
        result = subprocess.run(["openssl", *args], input=stdin, capture_output=True,
                                pass_fds=fds, timeout=20, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Invalid("无法调用 OpenSSL 3，请检查安装及运行环境") from exc
    require(result.returncode == 0, "Ed25519 密钥格式、口令或签名验证失败")
    return result.stdout


@contextmanager
def key_file(path, *, private):
    with read_file(path) as stream:
        info = os.fstat(stream.fileno())
        require(0 < info.st_size <= 16384, "密钥文件长度异常")
        header = stream.readline(128).strip()
        password = b"\n"
        if private:
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o077,
                    "私钥必须归当前用户所有，且只有本人可读写，请使用 chmod 600")
            require(header in (b"-----BEGIN PRIVATE KEY-----", b"-----BEGIN ENCRYPTED PRIVATE KEY-----"),
                    "私钥应为 PKCS#8 PEM")
            if header == b"-----BEGIN ENCRYPTED PRIVATE KEY-----":
                require(sys.stdin.isatty(), "加密私钥需在交互终端输入口令")
                password = getpass.getpass("私钥口令 ").encode("utf-8") + b"\n"
        else:
            require(header == b"-----BEGIN PUBLIC KEY-----", "公钥应为 SubjectPublicKeyInfo PEM")
        fd = stream.fileno()
        descriptor = f"/proc/self/fd/{fd}"
        key_args = ["-passin", "stdin"] if private else ["-pubin"]
        der = run_openssl(["pkey", *key_args, "-in", descriptor, "-pubout", "-outform", "DER"],
                          stdin=password, fds=(fd,))
        require(len(der) == len(ED25519_SPKI) + 32 and der.startswith(ED25519_SPKI),
                "仅接受 Ed25519 密钥")
        yield fd, descriptor, password, der


def fingerprint(public_key):
    with key_file(public_key, private=False) as (_, _, _, der):
        return hashlib.sha256(der).hexdigest()


def _verify_file(message, signature, pubpath, fds=()):
    require(len(signature) == 64, "Ed25519 签名应为 64 字节")
    proof = message.with_name("proof")
    proof.write_bytes(signature)
    run_openssl(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pubpath,
                 "-in", str(message), "-sigfile", str(proof)], fds=fds)


def sign(payload, private_key):
    """Sign exact input bytes. Reverify using the derived public key before returning."""
    with key_file(private_key, private=True) as (fd, descriptor, password, der):
        with tempfile.TemporaryDirectory(prefix="publish-sign-") as tmp:
            message = Path(tmp) / "message"
            message.write_bytes(payload)
            raw = run_openssl(["pkeyutl", "-sign", "-rawin", "-inkey", descriptor, "-passin", "stdin",
                               "-in", str(message)], stdin=password, fds=(fd,))
            public = Path(tmp) / "public.pem"
            public.write_bytes(run_openssl(["pkey", "-pubin", "-inform", "DER", "-outform", "PEM"],
                                            stdin=der))
            _verify_file(message, raw, str(public))
    return raw, hashlib.sha256(der).hexdigest()


def verify(payload, signature, public_key):
    with key_file(public_key, private=False) as (fd, descriptor, _, der):
        with tempfile.TemporaryDirectory(prefix="publish-verify-") as tmp:
            message = Path(tmp) / "message"
            message.write_bytes(payload)
            _verify_file(message, signature, descriptor, (fd,))
    return hashlib.sha256(der).hexdigest()
