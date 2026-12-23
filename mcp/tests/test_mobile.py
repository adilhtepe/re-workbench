"""Tests for the mobile tier that need neither Docker nor a real app.

The container commands themselves are not exercised here: see
docker/mobile/README.md for the smoke test.
"""

from __future__ import annotations

import plistlib
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from re_workbench_server import mobile  # noqa: E402

AWS = "AKIA" + "FAKEFAKEFAKE1234"
MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
  <uses-permission android:name="android.permission.READ_SMS"/>
  <permission android:name="com.example.P" android:protectionLevel="0x00000002"/>
  <application android:debuggable="true">
    <activity android:name=".Main">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <data android:scheme="demo" android:host="open"/>
      </intent-filter>
    </activity>
    <service android:name=".Closed" android:exported="false">
      <intent-filter><action android:name="x"/></intent-filter>
    </service>
    <provider android:name=".Files" android:authorities="a.b"/>
    <meta-data android:name="com.example.API_KEY" android:value="abcdefghijklmnop"/>
  </application>
</manifest>
"""


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()

    def archive(self, name: str, entries: dict[str, bytes]) -> str:
        path = self.dir / name
        with zipfile.ZipFile(path, "w") as z:
            for entry, data in entries.items():
                z.writestr(entry, data)
        return str(path)

    def apk(self, **extra: bytes) -> str:
        return self.archive("app.bin", {
            "AndroidManifest.xml": b"\x03\x00\x08\x00",
            "classes.dex": b"dex\n035\x00 key " + AWS.encode() + b"\x00http://api.example.invalid/x\x00",
            "lib/arm64-v8a/libflutter.so": b"\x7fELF",
            **extra,
        })


class Classify(Base):
    def test_content_decides_the_kind(self):
        self.assertEqual(mobile.classify(self.apk()), "apk")
        self.assertEqual(mobile.classify(self.archive("a.zip", {
            "BundleConfig.pb": b"", "base/manifest/AndroidManifest.xml": b""})), "aab")
        self.assertEqual(mobile.classify(self.archive("i", {"Payload/X.app/Info.plist": b""})), "ipa")
        self.assertEqual(mobile.classify(self.archive("s", {"base.apk": b""})), "split-apks")
        self.assertIsNone(mobile.classify(self.archive("plain.apk", {"readme": b""})))

    def test_triage(self):
        out = mobile.triage(self.apk())
        self.assertEqual(out["kind"], "apk")
        self.assertEqual(out["native_libs"], {"arm64-v8a": ["libflutter.so"]})
        self.assertIn("flutter", out["frameworks"])

    def test_ipa_plist(self):
        out = mobile.triage(self.archive("i.ipa", {"Payload/X.app/Info.plist": plistlib.dumps(
            {"CFBundleIdentifier": "com.example.x", "NSCameraUsageDescription": "why"})}))
        self.assertEqual(out["bundle_id"], "com.example.x")
        self.assertEqual(out["usage_descriptions"], ["NSCameraUsageDescription"])


class Secrets(Base):
    def test_scan_masks(self):
        items = mobile.scan(self.apk(**{"assets/c.json": b'{"password":"hunter2-value"}'}))
        values = {i["type"]: i["value"] for i in items}
        self.assertEqual(values["url-cleartext"], "http://api.example.invalid/x")
        self.assertIn("aws-access-key", values)
        self.assertIn("assigned-secret", values)
        everything = " ".join(i["value"] for i in items)
        self.assertNotIn(AWS, everything)
        self.assertNotIn("hunter2-value", everything)

    def test_url_credentials_are_masked(self):
        out = mobile.mask_text("https://bob:s3cretpass@h.invalid/?access_token=abcdef123456")
        self.assertNotIn("s3cretpass", out)
        self.assertNotIn("abcdef123456", out)


class Extract(Base):
    def test_hostile_names_stay_inside(self):
        work = self.dir / "work"
        work.mkdir()
        files = mobile.extract(self.apk(**{"../../evil.so": b"x", "/abs.so": b"x"}), work)
        self.assertEqual(len(files["native"]), 1)
        self.assertTrue(all(Path(p).is_relative_to(work) for g in files.values() for p in g))
        self.assertFalse((self.dir.parent / "evil.so").exists())


class Manifest(unittest.TestCase):
    def test_exported_components(self):
        out = mobile.parse_manifest(MANIFEST, target_sdk=33)
        self.assertEqual([c["name"] for c in out["exported"]], [".Main"])
        self.assertEqual(out["deeplinks"], ["demo://open -> .Main"])
        self.assertEqual(out["declared_permissions"], {"com.example.P": "signature"})
        self.assertNotIn("abcdefghijklmnop", str(out["meta_data"]))

    def test_old_provider_default_is_exported(self):
        out = mobile.parse_manifest(MANIFEST, target_sdk=16)
        self.assertIn(".Files", [c["name"] for c in out["exported"]])

    def test_dtd_refused(self):
        with self.assertRaises(mobile.MobileError):
            mobile.parse_manifest('<!DOCTYPE x [<!ENTITY a "b">]><manifest/>')


class Sandbox(unittest.TestCase):
    def test_docker_flags(self):
        argv = mobile.docker_argv(Path("/w/dir"), "n", "jadx", ["-d", "/work/o"])
        for flag in ("--network=none", "--read-only", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges", "--pull=never"):
            self.assertIn(flag, argv)
        self.assertEqual(sum(a.startswith("--mount=") for a in argv), 1)
        self.assertEqual(argv[-3:], [mobile.image(), "-d", "/work/o"])

    def test_comma_in_work_path_refused(self):
        with self.assertRaises(mobile.MobileError):
            mobile.docker_argv(Path("/w,source=/"), "n", "jadx", [])


if __name__ == "__main__":
    unittest.main()
