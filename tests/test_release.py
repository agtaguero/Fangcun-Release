"""All signing keys exist only for the lifetime of a temporary test directory."""
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

CLI = Path(__file__).resolve().parents[1] / "release.py"
sys.path.insert(0, str(CLI.parent))

from publisher import crypto, licenses, manifest, offline
from publisher.files import (BLOCK, Invalid, MANIFEST, SIGNATURE, SUMS, parse,
                             member_name, pretty, unique_names)

TARGET = {"product":"demo", "version":"2.0.0", "platform":"linux-x86_64"}


def keys(folder, prefix, algorithm="Ed25519", password=None):
    private = folder / f"{prefix}.pem"
    public = folder / f"{prefix}.pub"
    extra = ["-aes-256-cbc","-pass","stdin"] if password else []
    subprocess.run(["openssl","genpkey","-algorithm",algorithm,*extra,"-out",private],check=True,
                   input=password)
    private.chmod(0o600)
    extra = ["-passin","stdin"] if password else []
    subprocess.run(["openssl","pkey","-in",private,*extra,"-pubout","-out",public],check=True,
                   input=password)
    return private, public


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        folder = Path(temp.name)
        cls.private, cls.public = keys(folder,"release")
        cls.other_private, cls.other_public = keys(folder,"other")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.root = self.folder / "交付目录"
        self.root.mkdir()
        (self.root / "子目录").mkdir()
        (self.root / "子目录" / "说明 & 备注.txt").write_text("本地交付\n",encoding="utf-8")
        self.app = self.root / "demo.AppImage"
        self.app.write_bytes(b"placeholder-data")
        self.manifest = self.root / MANIFEST
        self.sig = self.root / SIGNATURE

    def signed(self):
        manifest.create(self.root, **TARGET)
        return manifest.sign_directory(self.root,self.private)

    def cli(self,*args,ok=True):
        result = subprocess.run([sys.executable,CLI,"--json",*args],capture_output=True,timeout=20)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stderr+result.stdout)
        data = json.loads(result.stdout)
        self.assertEqual(data["ok"],ok)
        return data


class ReleaseTests(Base):
    def test_deterministic_unsigned_and_sums(self):
        manifest.create(self.root,**TARGET)
        initial = self.manifest.read_bytes()
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET)
        manifest.create(self.root,**TARGET,replace=True)
        self.assertEqual(initial,self.manifest.read_bytes())
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root)
        release = manifest.write_checksums(self.root,allow_unsigned=True)
        self.assertFalse(release.signature)
        subprocess.run(["sha256sum","--check","--quiet",SUMS],cwd=self.root,check=True)
        manifest.verify_directory(self.root,allow_unsigned=True,**TARGET)
        (self.root/SUMS).write_text("bad")
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root,allow_unsigned=True)

    def test_cli_unsigned_receipt_and_external_report(self):
        out = self.folder/"readonly.json"
        args = ["--product","demo","--version","2.0.0","--platform","linux-x86_64"]
        data = self.cli("manifest",self.root,*args,"-o",out)
        self.assertEqual(data["files"],2)
        self.assertFalse(self.manifest.exists())
        flags = [*args,"--manifest",out,"--allow-unsigned"]
        receipt = self.cli("verify",self.root,*flags)
        self.assertFalse(receipt["signature_verified"])
        self.cli("report",self.root,*flags,"-o",self.folder/"report.html")
        html = (self.folder/"report.html").read_text()
        self.assertIn("未签名",html)
        self.assertIn("说明 &amp; 备注.txt",html)
        self.assertNotIn("<script",html)
        self.cli("report",self.root,*flags,"-o",self.folder/"report.json")
        note = json.loads((self.folder/"report.json").read_text())
        self.assertTrue(note["integrity_verified"])
        self.assertFalse(note["signature_verified"])
        self.cli("report",self.root,*flags,"-o",self.root/"report.html",ok=False)
        self.cli("verify",self.root,*flags,"--current","2.0.0",ok=False)
        self.assertFalse(self.manifest.exists())

    def test_cli_sign_interoperability(self):
        self.cli("manifest",self.root,"--product","demo","--platform","linux-x86_64","--version","2.0.0")
        result = self.cli("sign",self.root,"--private-key",self.private)
        self.assertEqual(result["key_sha256"],self.cli("fingerprint","--public-key",self.public)["key_sha256"])
        subprocess.run(["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",self.public,
                        "-in",self.manifest,"-sigfile",self.sig],check=True,capture_output=True)
        self.cli("checksums",self.root,"--public-key",self.public)
        self.cli("verify",self.root,"--public-key",self.public,"--current","1.20.5")
        self.cli("verify",self.root,"--allow-unsigned",ok=False)

    def test_encrypted_pkcs8_key(self):
        private, public = keys(self.folder,"encrypted",password=b"test-only-passphrase\n")
        with patch("sys.stdin.isatty",return_value=True), patch("getpass.getpass",return_value="test-only-passphrase"):
            signature, key = crypto.sign(b"hello",private)
        self.assertEqual(crypto.verify(b"hello",signature,public),key)

    def test_wrong_key_type_and_permissions(self):
        xkey, pub = keys(self.folder,"wrong","X25519")
        with self.assertRaises(Invalid):
            crypto.fingerprint(pub)
        with self.assertRaises(Invalid):
            crypto.sign(b"hello",xkey)
        own = self.folder/"test.pem"
        own.write_bytes(self.private.read_bytes())
        own.chmod(0o644)
        with self.assertRaises(Invalid):
            crypto.sign(b"hello",own)
        with self.assertRaises(Invalid):
            crypto.fingerprint(self.private)

    def test_signed_tampering_and_wrong_public_key(self):
        self.signed()
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root,public_key=self.other_public)
        raw = self.manifest.read_bytes()
        self.manifest.write_bytes(raw + b" ")
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root,public_key=self.public)
        self.manifest.write_bytes(raw)
        sig = self.sig.read_bytes()
        self.sig.write_bytes(bytes([sig[0]^1])+sig[1:])
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root,public_key=self.public)
        self.sig.unlink()
        with self.assertRaises(Invalid):
            manifest.verify_directory(self.root,public_key=self.public)

    def test_modified_missing_and_extra_files(self):
        self.signed()
        self.app.write_bytes(b"placeholder-datX")
        with self.assertRaisesRegex(Invalid,"SHA-256"):
            manifest.verify_directory(self.root,public_key=self.public)
        self.app.unlink()
        with self.assertRaisesRegex(Invalid,"缺失"):
            manifest.verify_directory(self.root,public_key=self.public)
        self.app.write_bytes(b"placeholder-data")
        (self.root/"extra.txt").touch()
        with self.assertRaisesRegex(Invalid,"清单外"):
            manifest.verify_directory(self.root,public_key=self.public)

    def test_single_file_receipt(self):
        self.signed()
        receipt = self.cli("verify-file",self.app,"--manifest",self.manifest,"--public-key",self.public)
        self.assertEqual(receipt["checked_file"]["sha256"],hashlib.sha256(self.app.read_bytes()).hexdigest())
        with self.assertRaises(Invalid):
            manifest.verify_file(self.app,self.manifest,name="missing.txt",public_key=self.public)
        self.app.write_bytes(b"changed")
        with self.assertRaises(Invalid):
            manifest.verify_file(self.app,self.manifest,public_key=self.public)

    def test_version_constraints(self):
        self.signed()
        for opts in ({"product":"wrong"},{"platform":"linux-aarch64"},{"version":"2.0.1"},
                     {"current":"2.0.0"},{"current":"3.0.0"},{"current":"1.2.03"}):
            with self.subTest(opts=opts),self.assertRaises(Invalid):
                manifest.verify_directory(self.root,public_key=self.public,**opts)
        self.assertGreater(manifest.version_tuple("1.10.0"),manifest.version_tuple("1.9.9"))

    def test_names_collisions_and_json(self):
        for name in ("", ".", "..", "/absolute", "./local", "../other", "a/../b", "a//b", "a\\b",
                     "C:escape", "name\nextra", "file.", "e\u0301", ".ssh/a", ".env", "RELEASE.JSON"):
            with self.subTest(name=name),self.assertRaises(Invalid):
                member_name(name)
        for names in (["a","A"], ["a","a/b"], ["foo/a","FOO/b"], ["a/b","a"]):
            with self.subTest(names=names),self.assertRaises(Invalid):
                unique_names(names)
        for raw in (b'{"x":1,"x":2}',b'{"v":NaN}',b'{}{}',b'\xff'):
            with self.assertRaises(Invalid):
                parse(raw)
        data = manifest.create(self.root,**TARGET)
        data["files"][0]["bytes"] = True
        with self.assertRaises(Invalid):
            manifest.validate_manifest(pretty(data))

    def test_symlinks_hardlinks_and_special_files(self):
        alias = self.folder/"alias"
        alias.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(Invalid):
            manifest.create(alias,**TARGET)
        for source in (self.app,self.folder, self.folder/"missing"):
            link = self.root/"link"
            link.symlink_to(source)
            with self.assertRaises(Invalid):
                manifest.create(self.root,**TARGET)
            link.unlink()
        target = self.root/"alias-hard"
        os.link(self.app,target)
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET)
        target.unlink()
        os.mkfifo(self.root/"fifo")
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET)

    def test_reserved_symlink_and_atomic_output(self):
        original = self.app.read_bytes()
        self.sig.symlink_to(self.app)
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET,replace=True)
        self.sig.unlink()
        output = self.folder/"external.json"
        output.symlink_to(self.app)
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET,output=output,replace=True)
        self.assertEqual(self.app.read_bytes(),original)

    def test_private_key_detection_and_cross_block_marker(self):
        bad = self.root/"renamed"
        bad.write_bytes(b"Z"*(BLOCK-20)+self.private.read_bytes())
        with self.assertRaises(Invalid):
            manifest.create(self.root,**TARGET)
        self.assertFalse(self.manifest.exists())
        bad.unlink()
        manifest.create(self.root,**TARGET)
        with self.assertRaises(Invalid):
            manifest.sign_directory(self.root,self.app)


class BundleTests(Base):
    def setUp(self):
        super().setUp()
        self.signed()
        self.package=self.folder/"update.zip"
        offline.bundle(self.root,self.package,self.public)

    def validate(self, **changes):
        args = {"platform":"linux-x86_64","product":"demo","current":"1.1.0"}
        args.update(changes)
        return offline.check_update(self.package,self.public,**args)

    def rewrite(self, transform=None, append=None):
        with zipfile.ZipFile(self.package) as z:
            items = [(entry,z.read(entry)) for entry in z.infolist()]
        if transform:
            items[2] = transform(*items[2])
        if append:
            items.append(append)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(self.package,"w") as z:
                for entry,data in items:
                    z.writestr(entry,data)

    def test_reproducible_and_platform_policy(self):
        self.validate()
        second=self.folder/"second.zip"
        self.cli("bundle",self.root,"--public-key",self.public,"--output",second)
        self.assertEqual(self.package.read_bytes(),second.read_bytes())
        self.cli("check-update",second,"--public-key",self.public,"--current","1.9.9",
                 "--platform","linux-x86_64","--product","demo")
        for changes in ({"product":"other"},{"platform":"linux-aarch64"},{"current":"2.0.0"},
                        {"current":"3.0.0"}):
            with self.assertRaises(Invalid):
                self.validate(**changes)
        self.assertFalse((self.folder/"demo.AppImage").exists())

    def test_unsupported_archive_member_types(self):
        def symlink(entry,data):
            entry.external_attr = (stat.S_IFLNK|0o777)<<16
            return entry,b"../outside"
        self.rewrite(symlink)
        with self.assertRaises(Invalid):
            self.validate()

    def test_traversal_duplicate_and_extra_file(self):
        original = self.package.read_bytes()
        for path in ("../escape","demo.AppImage","extras.exe","A\\b"):
            self.package.write_bytes(original)
            self.rewrite(append=(offline._entry(path),b"extra"))
            with self.assertRaises(Invalid):
                self.validate()
        self.assertFalse((self.folder/"escape").exists())

    def test_payload_tampering_even_if_crc_recomputed(self):
        self.rewrite(lambda entry,data:(entry,b"X"*len(data)))
        with self.assertRaisesRegex(Invalid,"SHA-256"):
            self.validate()

    def test_trailing_hidden_and_corrupt_data(self):
        raw = self.package.read_bytes()
        for corrupt in (raw[:-5],raw+b"extra",b"junk"+raw,b"broken",
                        raw[:4]+b"\x01"+raw[5:]):
            self.package.write_bytes(corrupt)
            with self.assertRaises((Invalid,zipfile.BadZipFile)):
                self.validate()

    def test_bundle_rejects_unsigned_and_wrong_key(self):
        with self.assertRaises(Invalid):
            offline.bundle(self.root,self.folder/"bad.zip",self.other_public)
        self.sig.unlink()
        with self.assertRaises(Invalid):
            offline.bundle(self.root,self.folder/"bad.zip",self.public)
        self.assertFalse((self.folder/"bad.zip").exists())


class LicenseTests(Base):
    def setUp(self):
        super().setUp()
        self.path=self.folder/"license.json"
        self.params={"product":"demo","subject":"sample-order-001","rights":["ocr","export.pdf"]}

    def test_cli_perpetual(self):
        self.cli("license-issue","--private-key",self.private,"--product","demo",
                 "--subject","sample-order-001","--right","ocr","--right","export.pdf",
                 "--perpetual","--output",self.path)
        args=["license-verify",self.path,"--public-key",self.public,"--product","demo"]
        record=self.cli(*args,"--require","ocr","--subject","sample-order-001")["license"]
        self.assertIsNone(record["expires"])
        self.cli(*args,"--require","premium",ok=False)
        self.cli(*args,"--subject","someone-else",ok=False)
        with self.assertRaises(Invalid):
            licenses.verify(self.path,self.public,product="wrong")
        with self.assertRaises(Invalid):
            licenses.verify(self.path,self.other_public,product="demo")

    def test_date_boundaries(self):
        with patch("publisher.licenses.today",return_value=date(2026,2,1)):
            licenses.issue(self.path,self.private,expires="2026-02-28",**self.params)
        with patch("publisher.licenses.today",return_value=date(2026,2,28)):
            licenses.verify(self.path,self.public,product="demo")
        with patch("publisher.licenses.today",return_value=date(2026,3,1)):
            with self.assertRaisesRegex(Invalid,"已过期"):
                licenses.verify(self.path,self.public,product="demo")
        with patch("publisher.licenses.today",return_value=date(2026,1,31)):
            with self.assertRaisesRegex(Invalid,"尚未生效"):
                licenses.verify(self.path,self.public,product="demo")

    def test_tampering(self):
        licenses.issue(self.path,self.private,perpetual=True,**self.params)
        raw=self.path.read_bytes()
        for field,value in (("subject","modified"),("issued","2000-01-01"),("rights",["premium"]),
                            ("product","fake"),("expires","2099-01-01")):
            data=json.loads(raw)
            data["license"][field]=value
            self.path.write_bytes(pretty(data))
            with self.assertRaises(Invalid):
                licenses.verify(self.path,self.public,product="demo")
        for field,value in (("signature","="),("key_sha256","0"*64),("algorithm","none")):
            data=json.loads(raw)
            data["proof"][field]=value
            self.path.write_bytes(pretty(data))
            with self.assertRaises(Invalid):
                licenses.verify(self.path,self.public,product="demo")

    def test_invalid_dates_and_empty_rights(self):
        for settings in ({},{"expires":"2026-02-29"},{"perpetual":True,"expires":"2099-01-01"},
                         {"perpetual":True,"rights":[]},{"perpetual":True,"rights":["x","x"]}):
            with self.assertRaises(Invalid):
                licenses.issue(self.path,self.private,**{**self.params,**settings})
        self.assertFalse(self.path.exists())


if __name__=="__main__":
    unittest.main()
