"""
Smoke test: scanner engine on a synthetic decompiled tree + FastAPI round
trip with a mocked decompiler pipeline. Run from the repo root:

    python3 tests/test_smoke.py

Covers the v2 features too: vendor secrets, emails, CVE banners (native),
UTF-16 strings, packer detection, tamper/patch detection, FP filters,
malware-family verdict, SHA cache, diff, source browser and AI endpoints
(with a mocked Gemini backend - no network, no key).
"""
import io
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
    String stripe = "sk_live_EXAMPLEKEY123";
    String devMail = "security-research@evil-corp.net";
    // false-positive noise that must NOT become endpoints:
    java.io.BufferedReader br = null;
    android.util.Log.i("x", "java.io.File and r.id.button and 0.4.0.127 and 1.3.6.1.4.1");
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
# tamper marker: Xposed hooking signature inside a source file
with open(os.path.join(jadx, "sources/com/badapp/Hooks.java"), "w") as f:
    f.write('package com.badapp;\n// patched build - uses XposedBridge hook helpers\nclass Hooks {}\n')

# native library with OpenSSL banner (CVE check) and a UTF-16LE URL (u16 scan)
so_dir = os.path.join(jadx, "resources/lib/arm64-v8a")
os.makedirs(so_dir)
with open(os.path.join(so_dir, "libnative.so"), "wb") as f:
    f.write(b"\x7fELF" + b"\x00" * 64)
    f.write(b"OpenSSL 1.0.1e 11 Feb 2013\x00")
    f.write(b"not a real ip: 0.4.0.127\x00")
    f.write("https://u16.evil-host.xyz/exfil".encode("utf-16-le") + b"\x00\x00")
# packer file signature (360 Jiagu) + Flutter fingerprints
with open(os.path.join(so_dir, "libjiagu.so"), "wb") as f:
    f.write(b"\x7fELF" + b"\x00" * 32)
with open(os.path.join(so_dir, "libflutter.so"), "wb") as f:
    f.write(b"\x7fELF" + b"\x00" * 32)
with open(os.path.join(so_dir, "libapp.so"), "wb") as f:
    f.write(b"\x7fELF" + b"\x00" * 32)
smali_pkg = os.path.join(apkt_dir := os.path.join(work, "apktool"), "smali/com/qihoo/util")
os.makedirs(smali_pkg)
with open(os.path.join(smali_pkg, "StubApp.smali"), "w") as f:
    f.write(".class public Lcom/qihoo/util/StubApp;\n.super Landroid/app/Application;\n")

apkt = apkt_dir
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
    android:usesCleartextTraffic="true" android:allowBackup="true"
    android:networkSecurityConfig="@xml/network_security_config">
    <activity android:name=".DeepActivity" android:exported="true">
      <intent-filter><data android:scheme="badapp" android:host="hook"/></intent-filter>
    </activity>
    <service android:name=".StealthService" android:exported="true"/>
  </application>
</manifest>''')
with open(os.path.join(apkt, "res/values/strings.xml"), "w") as f:
    f.write('<resources><string name="fb">https://app-measurement.com/api/ping</string></resources>')

pipeline = {
    "apk_path": "fake.apk", "original_name": "badapp.apk", "apk_size": 9 * 1024 * 1024,
    "apk_sha256": "ab" * 32, "scan_mode": "deep",
    "package": "com.badapp.app", "app_label": "Bad App", "version_name": "1.2",
    "version_code": "5", "min_sdk": "19", "target_sdk": "29",
    "permissions": [
        "android.permission.INTERNET", "android.permission.READ_SMS",
        "android.permission.SEND_SMS", "android.permission.READ_CONTACTS",
        "android.permission.CAMERA", "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.QUERY_ALL_PACKAGES",
        "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.RECORD_AUDIO",
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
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
all_hosts = {i["host"] for g in report["endpoints"]["groups"] for i in g["items"]}

# ---- original core assertions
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

# ---- v2: vendor secrets, emails, CVE, UTF-16, packers, tamper, FP filters
assert any("Stripe" in t for t in sev_titles), "Stripe key missed"
assert "evil-corp.net" in json.dumps(report["emails"]), "email extraction missed"
assert any(c["lib"] == "OpenSSL" and c["version"].startswith("1.0.1") for c in report["cve"]), \
    "OpenSSL CVE banner missed: %s" % report["cve"]
assert any("u16.evil-host.xyz" in i["host"] for g in report["endpoints"]["groups"]
           for i in g["items"]), "UTF-16 URL missed"
assert any(p["family"].startswith("360") for p in report["packers"]), "360 Jiagu packer missed"
assert any(t["name"].startswith("Xposed") for t in report["tamper"]), "Xposed tamper marker missed"
assert "Flutter" in report["meta"]["frameworks"], "Flutter fingerprint missed: %s" % report["meta"]["frameworks"]
# FP filters
assert "java.io" not in all_hosts, "FP: java.io leaked into endpoints"
assert "0.4.0.127" not in all_hosts, "FP: version-IP leaked into endpoints"
assert not any(h and h.startswith("r.id") for h in all_hosts), "FP: r.id leaked into endpoints"
assert "api.evil-server.xyz" in all_hosts, "real domain wrongly filtered"

# ---- v2: verdict engine
v = report["verdict"]
assert v and v.get("family"), "verdict missing"
assert v["fraud_likelihood"] >= 30, "verdict too soft for planted spyware evidence"
assert v.get("signals"), "verdict has no signals"

# ---- v2: manifest intel
mi = report["manifest_intel"]
assert "badapp://hook" in mi["deep_links"], "deep link missed"
assert any(e["name"].endswith("StealthService") and not e["has_permission"] for e in mi["exported"]), \
    "exported component detail missed"

# ---- v2: behavior map
bm = report["behavior_map"]
assert bm["sources"], "behavior map has no sources"
assert bm["destinations"], "behavior map has no destinations"

print("scanner OK - risk:", report["score"]["risk"], report["score"]["grade"],
      "| findings:", len(report["findings"]),
      "| verdict:", v["family"], str(v["fraud_likelihood"]) + "%",
      "| cve:", len(report["cve"]), "| packers:", len(report["packers"]),
      "| tamper:", len(report["tamper"]))

# ---------- FastAPI round trip with mocked pipeline ----------
import main  # noqa: E402
import decompiler  # noqa: E402


class FakePipeline:
    def __init__(self, apk_path, workdir_, cb=None, mode="deep"):
        self.cb = cb or (lambda p, m: None)
        self.mode = mode
        self.cb(10, "fake stage")

    def run(self):
        self.cb(95, "fake done")
        d = json.loads(json.dumps(pipeline))
        d["scan_mode"] = self.mode
        return d


decompiler.DecompilerPipeline = FakePipeline

from fastapi.testclient import TestClient  # noqa: E402

client = TestClient(main.app)
assert client.get("/healthz").status_code == 200

APK_BYTES = b"PK\x05\x06" + b"\x00" * 20
r = client.post("/analyze", files={"file": ("badapp.apk", APK_BYTES,
                                            "application/vnd.android.package-archive")},
                data={"mode": "fast"})
assert r.status_code == 200, r.text
assert r.json()["cached"] is False
jid = r.json()["id"]

status = {}
for _ in range(100):
    status = client.get("/api/analysis/%s" % jid).json()
    if status["status"] in ("done", "error"):
        break
    time.sleep(0.2)
assert status["status"] == "done", (status, (main.JOBS.get(jid) or {}).get("error_detail"))

html = client.get("/report/%s" % jid).text
for needle in ("com.badapp.app", "Risk score breakdown", "Signing certificate", "Endpoints",
               "Malware family verdict", "AI analysis"):
    assert needle in html, "missing in HTML: " + needle
assert client.get("/api/report/%s" % jid).status_code == 200
assert client.get("/history").status_code == 200
assert client.get("/").status_code == 200

# ---- v2: SHA cache (same bytes -> instant cached report)
r2 = client.post("/analyze", files={"file": ("badapp.apk", APK_BYTES,
                                             "application/vnd.android.package-archive")},
                 data={"mode": "deep"})
assert r2.status_code == 200, r2.text
assert r2.json()["cached"] is True, "SHA cache did not hit"
jid2 = r2.json()["id"]

# ---- v2: diff pages + api
assert client.get("/diff").status_code == 200
d = client.get("/api/diff/%s/%s" % (jid, jid2)).json()
assert "permissions" in d and "hosts" in d and "score_delta" in d
assert client.get("/diff/%s/%s" % (jid, jid2)).status_code == 200

# ---- v2: source browser (build a tree under the job workdir)
job_dir = main.WORK_DIR / jid
src = job_dir / "jadx" / "sources" / "com" / "app"
src.mkdir(parents=True, exist_ok=True)
(src / "Demo.java").write_text("package com.app;\n// TODO real demo\npublic class Demo { String u = \"https://browse-check.example.net/a\"; }\n")
assert client.get("/browse/%s" % jid).status_code == 200
ls = client.get("/api/browse/%s/ls" % jid).json()
assert any(d["name"] == "sources" for d in ls["dirs"]), "browse ls failed"
fileinfo = client.get("/api/browse/%s/file" % jid, params={"path": "sources/com/app/Demo.java"}).json()
assert "Demo" in fileinfo["content"], "browse file read failed"
sr = client.get("/api/browse/%s/search" % jid, params={"q": "Demo", "path": "sources"}).json()
assert any(r["file"].endswith("Demo.java") for r in sr["results"]), "browse search failed"
zr = client.get("/browse/%s/source.zip" % jid)
assert zr.status_code == 200 and zr.headers["content-type"] == "application/zip", "source.zip failed"

# ---- v2: tools page + cache clear + QR
assert client.get("/tools").status_code == 200
assert client.post("/api/tools/clear-cache").status_code == 200
qr = client.get("/tools/qr.svg")
assert qr.status_code == 200 and b"<svg" in qr.content.lower(), "QR svg failed"

# ---- v2: AI endpoints (disabled without key)
ai_out = client.post("/api/ai/verdict/%s" % jid).json()
assert ai_out.get("ok") is False and "GEMINI_API_KEY" in ai_out.get("error", ""), \
    "AI must refuse cleanly without a key"

# ---- v2: AI endpoints with a key + mocked Gemini backend (no network)
os.environ["GEMINI_API_KEY"] = "test-key-not-real"
import ai as AIMOD  # noqa: E402


def fake_post_generate(model, prompt, timeout):
    if "STRICT JSON" in prompt:
        return json.dumps({
            "verdict_headline": "Suspicious surveillance-style app",
            "plain_summary": "Planted evidence suggests data collection.",
            "fraud_likelihood": 71, "key_reasons": ["SMS + mic"], "recommendation": "Avoid.",
            "legit_possibility": "Unlikely.",
        })
    return "plain AI answer for: " + prompt[:40]


AIMOD._post_generate = fake_post_generate
vout = client.post("/api/ai/verdict/%s" % jid).json()
assert vout["ok"] is True and vout["data"]["fraud_likelihood"] == 71, "AI verdict mock failed"
hout = client.post("/api/ai/hindi/%s" % jid).json()
assert hout["ok"] is True, "AI hindi mock failed"
cout = client.post("/api/ai/chat/%s" % jid, json={"question": "kya problem hai?"}).json()
assert cout["ok"] is True, "AI chat mock failed"
eout = client.post("/api/ai/explain/%s" % jid, json={
    "severity": "high", "group": "secrets", "category": "test",
    "title": "t", "value": "v", "file": "f", "line": 1, "context": "", "note": ""}).json()
assert eout["ok"] is True, "AI explain mock failed"
cf = client.post("/api/ai/casefile/%s" % jid).json()
assert cf["ok"] is True, "AI casefile mock failed"
assert client.get("/api/ai/casefile/%s/download" % jid).status_code == 200

# cleanup mock key + delete jobs
del os.environ["GEMINI_API_KEY"]
assert client.delete("/api/analysis/%s" % jid).status_code == 200
assert client.delete("/api/analysis/%s" % jid2).status_code == 200

print("FastAPI round trip OK (cache, diff, browse, tools, AI-mocked)")
print("SMOKE TEST PASSED")

shutil.rmtree(work, ignore_errors=True)
shutil.rmtree(WORK, ignore_errors=True)
