"""
decompiler.py - wrappers around jadx, apktool, aapt, apksigner and openssl.

Handles .apk plus APK-set archives (.apks / .xapk / .apkm / .zip with base.apk),
extracts signing certificates (v1 PKCS#7 + APK Signing Block v2/v3 parser),
and returns a structured result consumed by scanner.analyze().

Every external tool degrades gracefully: if something is missing or fails,
warnings are recorded and the pipeline continues.
"""

import base64
import hashlib
import os
import re
import shutil
import struct  # noqa: F401  (kept for future signing-block tweaks)
import subprocess
import time
import zipfile
from pathlib import Path


def run_cmd(cmd, timeout=600, env=None, cwd=None):
    """Run a command; never raises. Returns (rc, stdout_tail, stderr_tail)."""
    try:
        p = subprocess.run(
            [str(c) for c in cmd],
            capture_output=True,
            timeout=timeout,
            env=env,
            cwd=cwd,
        )
        return (
            p.returncode,
            p.stdout.decode("utf-8", "replace")[-150000:],
            p.stderr.decode("utf-8", "replace")[-150000:],
        )
    except FileNotFoundError:
        return 127, "", "tool not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss: %s" % (timeout, " ".join(str(c) for c in cmd))
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def _tail(s, n=4000):
    return (s or "")[-n:]


def human_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            if unit == "B":
                return "%d B" % int(n)
            return "%.1f %s" % (n, unit)
        n /= 1024.0
    return "%.1f GB" % n


class DecompilerPipeline:
    def __init__(self, apk_path, workdir, progress_cb=None, mode="deep"):
        self.apk_path = Path(apk_path)
        self.workdir = Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.cb = progress_cb or (lambda pct, msg: None)
        self.mode = mode if mode in ("fast", "deep") else "deep"
        self.logs = {}
        self.warnings = []
        self.heap = os.environ.get("JAVA_MAX_HEAP", "1024m")
        self.timeout = int(os.environ.get("TOOL_TIMEOUT_MIN", "30")) * 60
        self._t0 = time.time()

    # ------------------------------------------------------------------ env
    def _env(self):
        env = os.environ.copy()
        env["JAVA_TOOL_OPTIONS"] = "-Xmx%s -Xss4m" % self.heap
        return env

    def _tool_version(self, cmd, regex=None):
        rc, out, err = run_cmd(cmd, timeout=90, env=self._env())
        text = out.strip() or err.strip()
        if rc != 0:
            return None
        if regex:
            m = re.search(regex, text)
            return m.group(1) if m else text.splitlines()[0] if text else None
        return text.splitlines()[0] if text else None

    # ------------------------------------------------------------------ run
    def run(self):
        result = {
            "original_name": self.apk_path.name,
            "apk_size": self.apk_path.stat().st_size,
            "apk_size_human": human_size(self.apk_path.stat().st_size),
            "scan_mode": self.mode,
            "splits": [],
            "permissions": [],
            "cert": {},
            "jadx_dir": None,
            "apktool_dir": None,
            "tool_versions": {},
            "logs": self.logs,
            "warnings": self.warnings,
            "_t0": self._t0,
        }

        # ---- 1. prepare (APK-set archives -> base.apk)
        self.cb(3, "Preparing APK...")
        try:
            apk, splits = self._prepare()
        except Exception as e:  # noqa: BLE001
            raise RuntimeError("Could not read uploaded file: %s" % e)
        result["splits"] = splits
        result["apk_path"] = str(apk)

        # ---- 2. sha256
        self.cb(8, "Computing SHA-256...")
        result["apk_sha256"] = self._sha256(apk)

        # ---- 3. aapt badging
        self.cb(12, "Reading app metadata (aapt)...")
        badging = self._aapt_badging(apk)
        result.update({k: v for k, v in badging.items() if v})

        # ---- 4. certificates
        self.cb(22, "Analyzing signing certificate...")
        result["cert"] = self._collect_cert(apk)

        # ---- 5. jadx
        self.cb(32, "Decompiling Java sources (jadx)... this can take a few minutes")
        jadx_dir, jadx_ok = self._jadx(apk)
        result["jadx_dir"] = str(jadx_dir) if jadx_ok else None
        if not jadx_ok:
            self.warnings.append(
                "jadx did not produce usable sources (missing tool, failure, or timeout). "
                "Analysis will rely on apktool resources + smali."
            )

        # ---- 6. apktool (skipped in fast mode)
        apktool_ok = False
        if self.mode == "fast":
            self.cb(60, "Fast mode: skipping resource decode (apktool)...")
            self.warnings.append(
                "Fast scan mode: apktool resource decode skipped - manifest-driven checks "
                "(cleartext, exported components, deep links) are limited in this mode."
            )
        else:
            self.cb(60, "Decoding resources & manifest (apktool)...")
            apktool_dir, apktool_ok = self._apktool(apk)
            result["apktool_dir"] = str(apktool_dir) if apktool_ok else None
            if not apktool_ok:
                self.warnings.append(
                    "apktool decode failed - resources/manifest fallback limited."
                )

        # ---- 7. permissions (aapt + manifest fallback)
        self.cb(82, "Collecting permissions...")
        perms = badging.get("permissions") or []
        if apktool_ok and (not perms or len(perms) < 2):
            more = self._manifest_permissions(apktool_dir)
            for p in more:
                if p not in perms:
                    perms.append(p)
        result["permissions"] = perms

        # ---- 8. stats + versions
        self.cb(90, "Collecting tool versions...")
        result["tool_versions"] = {
            "jadx": self._tool_version(["jadx", "--version"]),
            "apktool": self._tool_version(["apktool", "--version"]),
            "apksigner": self._tool_version(["apksigner", "--version"]),
            "aapt": self._tool_version(["aapt", "version"], regex=r"Android Asset Packaging Tool \\(aapt\\) v([0-9.]+)"),
        }
        self.cb(95, "Handing over to scanner...")
        return result

    # ------------------------------------------------------------- steps
    def _prepare(self):
        src = self.apk_path
        suffix = src.suffix.lower()
        if suffix == ".apk":
            return src, []
        # .apks / .xapk / .apkm / .zip -> find base.apk inside
        self.cb(5, "Extracting base APK from %s archive..." % suffix)
        with zipfile.ZipFile(src) as z:
            names = z.namelist()
            if len(names) > 50000:
                raise ValueError("Archive contains too many entries (>50k)")
            apk_names = [n for n in names if n.lower().endswith(".apk")]
            if not apk_names:
                raise ValueError("No .apk entries inside the uploaded archive")
            total = sum(i.file_size for i in z.infolist())
            if total > 4 * 1024 ** 3:
                raise ValueError("Archive extracts to more than 4 GB (zip-bomb protection)")
            base = None
            for cand in apk_names:
                if cand.lower() == "base.apk" or cand.lower().endswith("/base.apk"):
                    base = cand
                    break
            if base is None:
                base = sorted(apk_names, key=lambda n: (0 if "base" in n.lower() else 1, len(n)))[0]
            target = self.workdir / "base.apk"
            with z.open(base) as f_in, open(target, "wb") as f_out:
                shutil.copyfileobj(f_in, f_out, 1024 * 1024)
            self.logs["apks_extract"] = "picked %s from %d apk entries" % (base, len(apk_names))
            return target, [{"name": n, "size": z.getinfo(n).file_size} for n in apk_names]

    def _sha256(self, path):
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()

    def _aapt_badging(self, apk):
        rc, out, err = run_cmd(["aapt", "dump", "badging", str(apk)],
                               timeout=180, env=self._env())
        self.logs["aapt_badging"] = _tail(out or err, 3000)
        info = {"permissions": []}
        if rc != 0:
            self.warnings.append("aapt unavailable or failed - metadata limited to apktool output.")
            return info
        m = re.search(r"^package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'", out, re.M)
        if m:
            info["package"], info["version_code"], info["version_name"] = m.groups()
        m = re.search(r"^sdkVersion:'([^']*)'", out, re.M)
        if m:
            info["min_sdk"] = m.group(1)
        m = re.search(r"^targetSdkVersion:'([^']*)'", out, re.M)
        if m:
            info["target_sdk"] = m.group(1)
        m = re.search(r"^application-label:'([^']*)'", out, re.M)
        if m:
            info["app_label"] = m.group(1)
        m = re.search(r"^launchable-activity: name='([^']*)'", out, re.M)
        if m:
            info["launchable_activity"] = m.group(1)
        info["permissions"] = re.findall(r"^uses-permission: name='([^']*)'", out, re.M)
        if not info["permissions"]:
            info["permissions"] = re.findall(r"uses-permission[^:]*: name='([^']*)'", out, re.M)
        return info

    def _jadx(self, apk):
        out = self.workdir / "jadx"
        threads = min(4, os.cpu_count() or 2)
        rc, out_s, err = run_cmd(
            ["jadx", "--no-res", "--show-bad-code", "-j", threads, "-d", str(out), str(apk)],
            timeout=self.timeout,
            env=self._env(),
        )
        self.logs["jadx"] = _tail(out_s or err, 6000)
        n_java = 0
        if out.is_dir():
            for _root, _dirs, files in os.walk(out):
                n_java += sum(1 for f in files if f.endswith(".java"))
                if n_java > 50:
                    break
        ok = n_java >= 10
        if rc not in (0, 1):
            self.warnings.append("jadx exited with code %s (partial output may exist)." % rc)
        return out, ok

    def _apktool(self, apk):
        out = self.workdir / "apktool"
        rc, out_s, err = run_cmd(
            ["apktool", "d", "-f", "-o", str(out), str(apk)],
            timeout=self.timeout,
            env=self._env(),
        )
        self.logs["apktool"] = _tail(out_s or err, 6000)
        ok = (out / "AndroidManifest.xml").is_file()
        if not ok and rc == 127:
            self.warnings.append("apktool binary not found in image.")
        return out, ok

    def _manifest_permissions(self, apktool_dir):
        try:
            text = (apktool_dir / "AndroidManifest.xml").read_text(errors="replace")
        except Exception:
            return []
        return re.findall(r'<uses-permission(?:-sdk-23)?\s+android:name="([^"]+)"', text)

    # ------------------------------------------------------------- certs
    def _collect_cert(self, apk):
        cert = {
            "status": "unknown",
            "source": None,
            "schemes": {"v1": None, "v2": None, "v3": None, "v4": None},
            "verified_by_apksigner": None,
            "warnings": [],
            "risks": [],
        }

        # --- apksigner: schemes + DN + digests (works for v1/v2/v3)
        rc, out, err = run_cmd(
            ["apksigner", "verify", "--print-certs", "--verbose", str(apk)],
            timeout=300, env=self._env(),
        )
        self.logs["apksigner"] = _tail(out or err, 5000)
        cert["verified_by_apksigner"] = (rc == 0)
        for m in re.finditer(r"Verified using v(\d) scheme \([^)]*\):\s*(true|false)", out, re.I):
            cert["schemes"]["v%s" % m.group(1)] = (m.group(2).lower() == "true")
        m = re.search(r"Signer #1 certificate DN:\s*(.+)", out)
        if m:
            cert["subject"] = m.group(1).strip()
        m = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-f]+)", out, re.I)
        if m:
            cert["sha256_from_apksigner"] = m.group(1).lower()

        # --- DER extraction: signing block first (v2/v3), then v1 PKCS#7
        der, source = self._extract_cert_der(apk)
        if der:
            cert["source"] = source
            cert["status"] = "ok"
            cert["sha256"] = hashlib.sha256(der).hexdigest()
            cert["sha1"] = hashlib.sha1(der).hexdigest()
            details = self._openssl_x509_details(der)
            cert.update(details)
        else:
            if rc == 127:
                cert["status"] = "limited"
                cert["notes"] = "apksigner not available; certificate details limited."
            elif not cert.get("schemes", {}).get("v1") and not cert["verified_by_apksigner"]:
                cert["status"] = "missing"
                self.warnings.append("No signature block or v1 signature found - APK may be unsigned.")
            else:
                cert["status"] = "limited"
                cert["notes"] = "Certificate DER could not be extracted; scheme info only."

        # --- risk assessment
        subj = (cert.get("subject") or "") + " " + (cert.get("issuer") or "")
        if cert.get("status") == "missing":
            cert["risks"].append((
                "critical", "No valid signing certificate found",
                "The APK appears unsigned or the signature could not be parsed. Untrusted source - do not install.",
            ))
        elif cert.get("status") == "limited":
            cert["risks"].append((
                "low", "Certificate details partially unavailable",
                cert.get("notes") or "Scheme information only.",
            ))
        if re.search(r"androiddebugkey|Android Debug|CN=Android Debug", subj, re.I):
            cert["risks"].append((
                "high", "Debug signing certificate",
                "The APK is signed with the public Android debug key. It cannot be verified against any official publisher - common in repackaged/fake apps.",
            ))
        bits = cert.get("key_bits")
        if bits and bits < 2048:
            cert["risks"].append((
                "high", "Weak signing key (%d bits)" % bits,
                "Signing keys below RSA-2048 are considered weak.",
            ))
        if cert.get("expired"):
            cert["risks"].append((
                "high", "Signing certificate expired on %s" % cert.get("valid_until"),
                "Expired certificates indicate an unmaintained or tampered build.",
            ))
        schemes = cert["schemes"]
        if cert["status"] == "ok" and not schemes.get("v2") and not schemes.get("v3"):
            cert["risks"].append((
                "medium", "Only v1 (JAR) signature present",
                "v1-only signing no longer satisfies modern Android (P+) requirements and is vulnerable to Janus-style modification on older devices.",
            ))
        if cert["verified_by_apksigner"] is False and cert["status"] != "missing":
            cert["risks"].append((
                "medium", "apksigner could not fully verify the signature",
                "Signature may be broken or use an unusual scheme - verify manually.",
            ))
        return cert

    def _extract_cert_der(self, apk):
        # 1) APK Signing Block v2 (0x7109871a) / v3 (0xf05368c0)
        der = self._cert_from_signing_block(apk)
        if der:
            return der, "APK Signing Block (v2/v3)"
        # 2) v1: META-INF/*.(RSA|DSA|EC) PKCS#7
        try:
            with zipfile.ZipFile(apk) as z:
                for n in z.namelist():
                    if re.match(r"^META-INF/.*\.(RSA|DSA|EC)$", n, re.I):
                        p7 = z.read(n)
                        der = self._pkcs7_to_der(p7)
                        if der:
                            return der, "v1 JAR signature (%s)" % n
        except Exception:
            pass
        return None, None

    def _pkcs7_to_der(self, p7der):
        import tempfile

        with tempfile.NamedTemporaryFile(suffix=".p7", delete=False) as f:
            f.write(p7der)
            tmp = f.name
        try:
            rc, out, err = run_cmd(["openssl", "pkcs7", "-inform", "DER", "-print_certs",
                                    "-in", tmp], timeout=90)
            if rc != 0:
                return None
            m = re.search(
                r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", out, re.S)
            if not m:
                return None
            return base64.b64decode("".join(m.group(1).split()))
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _cert_from_signing_block(self, apk):
        try:
            size = os.path.getsize(apk)
            if size < 40:
                return None
            with open(apk, "rb") as f:
                f.seek(max(0, size - 66000))
                tail = f.read()
                idx = tail.rfind(b"PK\x05\x06")
                if idx < 0:
                    return None
                if idx + 22 > len(tail):
                    return None
                cd_off = int.from_bytes(tail[idx + 16:idx + 20], "little")
                if cd_off <= 0 or cd_off > size:
                    return None
                if cd_off < 40:
                    return None
                f.seek(cd_off - 24)
                magic_zone = f.read(24)
                if magic_zone[8:] != b"APK Sig Block 42":
                    return None
                block_size = int.from_bytes(magic_zone[:8], "little")
                if block_size <= 24 or cd_off - block_size < 0:
                    return None
                pairs_len = block_size - 24
                f.seek(cd_off - block_size)
                data = f.read(pairs_len)
        except Exception:
            return None

        v2_id, v3_id = 0x7109871a, 0xF05368C0
        blob = None
        off = 0
        try:
            while off + 12 <= len(data):
                plen = int.from_bytes(data[off:off + 8], "little")
                off += 8
                if plen < 4 or off + plen > len(data):
                    break
                pid = int.from_bytes(data[off:off + 4], "little")
                val = data[off + 4:off + plen]
                off += plen
                if pid in (v2_id, v3_id) and val:
                    blob = val
                    break
        except Exception:
            return None
        if not blob:
            return None
        try:
            return self._first_cert_from_signer_blob(blob)
        except Exception:
            return None

    @staticmethod
    def _u32(b, o):
        return int.from_bytes(b[o:o + 4], "little"), o + 4

    def _first_cert_from_signer_blob(self, blob):
        # blob: length-prefixed sequence of signers
        total, o = self._u32(blob, 0)
        slen, o = self._u32(blob, o)
        sb = blob[o:o + slen]
        sdlen, o2 = self._u32(sb, 0)
        sd = sb[o2:o2 + sdlen]
        # signed data: digests (len-prefixed), certificates (len-prefixed), attrs
        q = 0
        dlen, q = self._u32(sd, q)
        q += dlen
        clen, q = self._u32(sd, q)
        certs_blob = sd[q:q + clen]
        r = 0
        c0len, r = self._u32(certs_blob, r)
        return certs_blob[r:r + c0len] or None

    def _openssl_x509_details(self, der):
        import tempfile

        details = {}
        with tempfile.NamedTemporaryFile(suffix=".der", delete=False) as f:
            f.write(der)
            tmp = f.name
        try:
            rc, out, err = run_cmd(["openssl", "x509", "-inform", "DER", "-noout", "-text",
                                    "-in", tmp], timeout=90)
            if rc != 0:
                details["notes"] = "openssl unavailable - subject/validity not parsed."
                return details
            text = out
            m = re.search(r"^\s*Subject:\s*(.+)$", text, re.M)
            if m:
                details["subject"] = m.group(1).strip()
            m = re.search(r"^\s*Issuer:\s*(.+)$", text, re.M)
            if m:
                details["issuer"] = m.group(1).strip()
            m = re.search(r"Not Before:\s*(.+)", text)
            if m:
                details["valid_from"] = m.group(1).strip()
            m = re.search(r"Not After\s*:\s*(.+)", text)
            if m:
                details["valid_until"] = m.group(1).strip()
            m = re.search(r"Public-Key:\s*\((\d+)", text)
            if m:
                details["key_bits"] = int(m.group(1))
                details["key_algorithm"] = "RSA" if "rsaEncryption" in text else "EC/Other"
            m = re.search(r"Signature Algorithm:\s*(\S+)", text)
            if m:
                details["signature_algorithm"] = m.group(1)
            m = re.search(r"Serial Number:\s*([0-9a-fA-F]+)", text)
            if m:
                details["serial"] = m.group(1)
            # expiry check
            va = details.get("valid_until")
            if va:
                try:
                    from datetime import datetime, timezone

                    cleaned = re.sub(r"\s+", " ", va).replace(" GMT", "").strip()
                    dt = datetime.strptime(cleaned, "%b %d %H:%M:%S %Y").replace(
                        tzinfo=timezone.utc)
                    details["_valid_until_dt"] = dt.isoformat()
                    if dt < datetime.now(timezone.utc):
                        details["expired"] = True
                except Exception:
                    pass
            # self-signed check
            subj = details.get("subject", "")
            iss = details.get("issuer", "")
            if subj and iss and subj.split(",")[0] == iss.split(",")[0] and subj == iss:
                details["self_signed"] = True
            return details
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
