"""Smoke test: scanner engine on a synthetic decompiled tree + FastAPI round
trip with a mocked decompiler pipeline. Run from the repo root:

    python3 tests/test_smoke.py
"""
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

WORK = tempfile.mkdtemp(prefix="apk-smoke-")
os.environ["DATA_DIR"] = WORK

from scanner import analyze  # noqa: E402

# ---------- synthetic decompiled tree with planted evidence ----------
work = tempfile.mkdtemp()
jadx = os.path.join(work, "jadx")
os.makedirs(os.path.join(jadx, "sources/com/badapp"))
with open(os.path.join(jadx, "sources/com/badapp/MainActivity.java"), "w") as f:
    f.write('''
package com.badapp;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.Cipher;
public class MainActivity {
  void go() {
    String key = "1234567890abcdef1234567890abcdef";
    SecretKeySpec s = new SecretKeySpec(key.getBytes(), "AES");
    Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
    String u = "https://api.evil-server.xyz/v1/upload";
    String u2 = "http://103.25.14.9/collect.php";
    String akia = "AKIAIOSFODNN7EXAMPLE";
    String tg = "bot7712345678:AAHFIQksdjflskdjfXXXXXXXXXXXXXXXXXXX";
  }
  boolean isEmulator() { return Build.FINGERPRINT.startsWith("generic"); }
  void execShell() throws Exception { Runtime.getRuntime().exec("su"); }
}
''')
with open(os.path.join(jadx, "sources/com/badapp/Trust.java"), "w") as f:
    f.write('''
package com.badapp;
public class Trust implements javax.net.ssl.X509TrustManager {
  public void checkServerTrusted(java.security.cert.X509Certificate[] a, String b) {
  }
  public void checkClientTrusted(java.security.cert.X509Certificate[] a, String b) { }
  public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
}
''')
apkt = os.path.join(work, "apktool")
os.makedirs(os.path.join(apkt, "res/values"))
with open(os.path.join(apkt, "AndroidManifest.xml"), "w") as f:
    f.write('''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
  package="com.badapp.app" android:versionCode="5" android:versionName="1.2">
  <uses-sdk android:minSdkVersion="19" android:targetSdkVersion="29"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <uses-permission android:name="android.permission.SEND_SMS"/>
  <uses-permission android:name="android.permission.READ_CONTACTS"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>
  <uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED"/>
  <uses-permission android:name="android.permission.RECORD_AUDIO"/>
  <application android:label="Bad App" android:debuggable="true"
    android:usesCleartextTraffic="true" android:allowBackup="true"/>
</manifest>''')
with open(os.path.join(apkt, "res/values/strings.xml"), "w") as f:
    f.write('<resources><string name="fb">https://app-measurement.com/api/ping</string></resources>')

pipeline = {
    "apk_path": "fake.apk", "original_name": "badapp.apk", "apk_size": 9 * 1024 * 1024,
    "apk_sha256": "ab" * 32,
    "package": "com.badapp.app", "app_label": "Bad App", "version_name": "1.2",
    "version_code": "5", "min_sdk": "19", "target_sdk": "29",
    "permissions": [
        "android.permission.INTERNET", "android.permission.READ_SMS",
        "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
        "android.permission.CAMERA", "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.QUERY_ALL_PACKAGES",
        "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.RECORD_AUDIO",
    ],
    "cert": {
        "status": "ok", "source": "v1 JAR signature (META-INF/CERT.RSA)",
        "subject": "CN=Android Debug, O=Android", "issuer": "CN=Android Debug, O=Android",
        "valid_from": "Jan 01 00:00:00 2024", "valid_until": "Jan 01 00:00:00 2054",
        "key_algorithm": "RSA", "key_bits": 2048, "signature_algorithm": "sha1WithRSAEncryption",
        "sha256": "ab" * 32,
        "schemes": {"v1": True, "v2": False, "v3": False, "v4": False},
        "verified_by_apksigner": False,
        "warnings": [], "risks": [
            ("high", "Debug signing certificate",
             "The APK is signed with the public Android debug key."),
            ("medium", "Only v1 (JAR) signature present",
             "v1-only signing no longer satisfies modern Android requirements."),
        ],
    },
    "jadx_dir": jadx, "apktool_dir": apkt, "splits": [],
    "tool_versions": {"jadx": "1.5.0", "apktool": "2.9.3", "apksigner": None, "aapt": None},
    "logs": {"jadx": "info: some jadx log"}, "warnings": [], "_t0": time.time() - 42,
}

report = analyze(pipeline)
groups = {}
for f in report["findings"]:
    groups.setdefault(f["group"], []).append(f)

sev_titles = [f["title"] for f in groups.get("secrets", [])]
crypto_titles = [f["title"] for f in groups.get("crypto", [])]
code_titles = [f["title"] for f in groups.get("code_risks", [])]
kinds = [g["kind"] for g in report["endpoints"]["groups"]]

assert any("AWS" in t for t in sev_titles), "AWS key missed"
assert any("Telegram" in t for t in sev_titles), "Telegram token missed"
assert any("SecretKeySpec" in t or "key" in t.lower() for t in crypto_titles), "sks missed"
assert any("ECB" in t or "Weak Cipher" in t for t in crypto_titles), "ecb missed"
assert any("checkServerTrusted" in t or "TrustManager" in t for t in code_titles), "trust missed"
assert any("Emulator" in t or "emulator" in t for t in code_titles), "emulator missed"
assert any("Executes OS commands" in t or "exec" in t.lower() for t in code_titles), "exec missed"
assert report["permissions"]["flags"], "perm flags missing"
assert "analytics" in kinds, "analytics endpoint missing"
assert report["score"]["risk"] >= 50, "risk too low"

print("scanner OK - risk:", report["score"]["risk"], report["score"]["grade"],
      "| findings:", len(report["findings"]))

# ---------- FastAPI round trip with mocked pipeline ----------
import main  # noqa: E402
import decompiler  # noqa: E402


class FakePipeline:
    def __init__(self, apk_path, workdir, cb=None):
        self.cb = cb or (lambda p, m: None)
        self.cb(10, "fake stage")

    def run(self):
        self.cb(95, "fake done")
        return json.loads(json.dumps(pipeline))


decompiler.DecompilerPipeline = FakePipeline

from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(main.app)
assert client.get("/healthz").status_code == 200
r = client.post("/analyze", files={"file": ("badapp.apk", b"PK\x05\x06" + b"\x00" * 20,
                                            "application/vnd.android.package-archive")})
assert r.status_code == 200, r.text
jid = r.json()["id"]

status = {}
for _ in range(100):
    status = client.get("/api/analysis/%s" % jid).json()
    if status["status"] in ("done", "error"):
        break
    time.sleep(0.2)
assert status["status"] == "done", (status, (main.JOBS.get(jid) or {}).get("error_detail"))

html = client.get("/report/%s" % jid).text
for needle in ("com.badapp.app", "Risk score breakdown", "Signing certificate", "Endpoints"):
    assert needle in html, "missing in HTML: " + needle
assert client.get("/api/report/%s" % jid).status_code == 200
assert client.get("/history").status_code == 200
assert client.get("/").status_code == 200
assert client.delete("/api/analysis/%s" % jid).status_code == 200
print("FastAPI round trip OK")
print("SMOKE TEST PASSED")

shutil.rmtree(work, ignore_errors=True)
shutil.rmtree(WORK, ignore_errors=True)
