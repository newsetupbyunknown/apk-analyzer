# APK Security Analyzer

Standalone, offline APK security scanner. Upload an `.apk` (or `.apks` / `.xapk` /
`.apkm` / `.zip` APK-set) and get a complete scored report: decompiled-source review,
hardcoded secrets & crypto keys, API endpoint inventory, permission analysis,
signing-certificate checks, tracker/SDK fingerprinting and fraud indicators.

Built for developers auditing their own releases and for ethical-hacker review of
potentially scam/fraud apps.

## What it detects

- **Hardcoded secrets**: AWS keys (`AKIA...`), Google API keys (`AIza...`), JWT tokens,
  Slack tokens, Mailgun keys, PEM private-key blocks, high-entropy Base64 blobs,
  hex key material (entropy-scored), generic `password=`/`api_key=` literals.
- **Crypto usage**: `SecretKeySpec` built from string literals, static IVs
  (`IvParameterSpec`), weak ciphers/modes (`DES`, `RC4`, `ECB`), RSA without padding,
  RSA keys <= 1024 bits.
- **Endpoints**: every URL / bare domain / IPv4 found in sources, resources and even
  native-library strings - classified into backend, analytics/trackers, ads, push,
  cloud, payments, social, and "unknown (verify)". Cleartext-HTTP and Firebase DB URLs flagged.
- **Permissions**: full manifest classification (dangerous / special / signature /
  custom / normal) with risk notes and surveillance-combination flags
  (SMS + contacts, overlay + installer, accessibility service, etc.).
- **Code risks**: trust-all SSL / empty `checkServerTrusted`, `HostnameVerifier` returning
  true, WebView file/JS access & JS bridges, `DexClassLoader` dynamic loading,
  `Runtime.exec`, SQL string-concatenation, world-readable files, debuggable manifest.
- **Signing certificate**: v1/v2/v3 scheme detection (apksigner), DER extraction via a
  built-in APK Signing Block parser plus openssl, key size, expiry, debug-key detection.
- **Trackers/SDKs**: 30+ fingerprints (AdMob, Facebook, AppsFlyer, Adjust, Branch,
  OneSignal, Crashlytics, Pangle/ByteDance, Tencent, Unity Ads, ...).
- **Risk score**: weighted 0-100 score with A-F grade and per-group breakdown.

## Architecture

```
upload (.apk/.apks/.xapk)
   |
   v
main.py (FastAPI)  -- background job, progress polling
   |
   v
decompiler.py
   |- .apks/.xapk -> base.apk extraction
   |- aapt dump badging        (package, version, permissions)
   |- apksigner verify         (v1/v2/v3 schemes, digests)
   |- APK Signing Block parser + openssl  (cert details)
   |- jadx --no-res            (DEX -> Java sources)
   |- apktool d                (resources, manifest, smali)
   v
scanner.py
   |- line-by-line regex engine over all text files
   |- strings-scan over native libraries / binaries
   |- endpoint classification & dedupe
   |- permission risk analysis, tracker fingerprints
   |- weighted score (A-F)
   v
report.html (dark UI, filters, print/PDF)  +  report.json (machine readable)
```

## Quick start (local)

```bash
docker build -t apk-analyzer .
docker run --rm -p 8000:8000 -e PORT=8000 apk-analyzer
# open http://localhost:8000
```

Or with docker compose / on Render - see [DEPLOY_RENDER.md](DEPLOY_RENDER.md).

## API

| Method | Path | Description |
|---|---|---|
| POST | `/analyze` | multipart `file` field; returns `{id, redirect}` |
| GET | `/analysis/{id}` | progress page |
| GET | `/api/analysis/{id}` | job status JSON (poll while running) |
| GET | `/report/{id}` | HTML report |
| GET | `/api/report/{id}` | report JSON |
| GET | `/api/report/{id}/download` | JSON download |
| GET | `/history` | recent scans |
| GET | `/healthz` | health check |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `DATA_DIR` | `/tmp/apk-analyzer` | uploads / reports / workdirs |
| `MAX_UPLOAD_MB` | `300` | upload size limit |
| `MAX_CONCURRENT_SCANS` | `1` | parallel analysis slots |
| `TOOL_TIMEOUT_MIN` | `30` | per-tool timeout (jadx/apktool) |
| `JAVA_MAX_HEAP` | `1024m` | JVM heap for jadx/apktool |
| `RETENTION_HOURS` | `24` | report retention before auto-delete |

## Notes & limitations

- **Static analysis only**: no emulation/dynamic analysis; encrypted or packed
  (360 Jiagu, SecNeo, Ijiami...) payloads hide from jadx - packers still show up
  via native-library fingerprints.
- **RAM matters**: large APKs need 1-2 GB heap for jadx. If scans fail, raise the
  instance size or lower `JAVA_MAX_HEAP`.
- Reports/workdirs auto-delete after `RETENTION_HOURS`.
- DNS/HTTP requests are **not** made to any discovered endpoint; everything is offline.

## Legal / ethical use

This tool is for analyzing APKs you own or are authorized to audit (your releases,
security reviews, fraud investigation). Do not use it against apps you have no right
to examine, and do not redistribute decompiled code.
