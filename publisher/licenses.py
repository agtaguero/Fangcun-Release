"""Standalone offline license records. No device inspection or app integration."""
from __future__ import annotations

import base64
import binascii
from datetime import datetime, timezone, date
import re
import secrets

from . import crypto
from .files import (Invalid, abs_path, canonical, fields, parse, pretty,
                    read_limit, require, save, text_ok)
from .manifest import check_product

SCHEMA = "offline-license/v1"
RIGHT = re.compile(r"[a-z][a-z0-9._:-]{0,63}")
MAX_LICENSE = 65536


def today():
    return datetime.now(timezone.utc).date()


def calendar_date(value):
    require(type(value) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value),
            "日期格式应为 YYYY-MM-DD")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise Invalid("无效日期") from exc


def right_list(items):
    require(type(items) is list and 0 < len(items) <= 64, "必须指定 1 至 64 个授权项")
    require(all(type(item) is str and RIGHT.fullmatch(item) for item in items), "授权标识格式错误")
    require(len(set(items)) == len(items), "授权项重复")


def validate(payload, on_date):
    fields(payload, ("schema", "id", "subject", "product", "issued", "expires", "rights"))
    require(payload["schema"] == SCHEMA, "未知的许可证格式")
    require(type(payload["id"]) is str and re.fullmatch("[a-f0-9]{32}", payload["id"]),
            "许可证编号格式错误")
    check_product(payload["product"])
    require(text_ok(payload["subject"], 100), "持有人编号不合法，请使用 1 至 100 个可见字符")
    right_list(payload["rights"])
    issued = calendar_date(payload["issued"])
    require(issued <= on_date, "许可证尚未生效，请检查当前 UTC 日期")
    if payload["expires"] is not None:
        end = calendar_date(payload["expires"])
        require(end >= issued, "许可证到期日早于签发日")
        require(on_date <= end, "许可证已过期")


def issue(path, private_key, *, product, subject, rights, expires=None, perpetual=False, replace=False):
    require(bool(perpetual) != (expires is not None), "必须指定到期日或明确选择永久授权")
    require(abs_path(path) != abs_path(private_key), "不能将许可证写入私钥文件")
    stamp = today()
    right_list(rights)
    payload = {"schema": SCHEMA, "id": secrets.token_hex(16), "subject": subject,
               "product": product, "issued": stamp.isoformat(), "expires": expires, "rights": sorted(rights)}
    validate(payload, stamp)
    signature, fingerprint = crypto.sign(canonical(payload), private_key)
    proof = {"algorithm": "Ed25519", "key_sha256": fingerprint,
             "signature": base64.b64encode(signature).decode("ascii")}
    save(path, pretty({"license": payload, "proof": proof}), replace=replace)
    return payload, fingerprint


def verify(path, public_key, *, product, subject=None, required=None):
    envelope = parse(read_limit(path, MAX_LICENSE))
    fields(envelope, ("license", "proof"))
    proof, payload = envelope["proof"], envelope["license"]
    fields(proof, ("algorithm", "key_sha256", "signature"))
    require(proof["algorithm"] == "Ed25519" and type(proof["signature"]) is str,
            "许可证签名格式错误")
    try:
        signature = base64.b64decode(proof["signature"], validate=True)
        require(base64.b64encode(signature).decode("ascii") == proof["signature"],
                "签名 Base64 格式不规范")
    except (binascii.Error, ValueError) as exc:
        raise Invalid("签名 Base64 格式不正确") from exc
    fingerprint = crypto.verify(canonical(payload), signature, public_key)
    require(proof["key_sha256"] == fingerprint, "公钥指纹不匹配")
    validate(payload, today())
    require(payload["product"] == product, "许可证产品不匹配")
    if subject is not None:
        require(payload["subject"] == subject, "许可证持有人不匹配")
    if required:
        right_list(required)
        require(set(required) <= set(payload["rights"]), "许可证缺少所需授权项")
    return payload, fingerprint
