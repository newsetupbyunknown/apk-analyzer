# APK Security Analyzer (v2.0)

Standalone, offline APK security scanner. Upload an `.apk` (or `.apks` / `.xapk` /
`.apkm` / `.zip` APK-set) and get a complete scored report: decompiled-source review,
hardcoded secrets & crypto keys, API endpoint inventory, permission analysis,
signing-certificate checks, tracker/SDK fingerprinting, vulnerable-library (CVE)
detection, packer/tamper detection and an offline malware-family verdict.
Optional Gemini-powered AI analysis on top (env key only, never stored).

Built for developers auditing their own releases and for ethical-hacker review of
potentially scam/fraud apps.

## What it detects

- **Hardcoded secrets**: AWS keys (`AKIA...`), Google API keys (`AIza...`), JWT tokens,
  Slack tokens, Mailgun keys, Telegram **bot tokens**, Discord webhooks, Stripe
  live/test keys, GitHub/GitLab tokens, SendGrid keys, Twilio/Square keys, MongoDB /
  PostgreSQL / MySQL / Redis connection strings, FTP URLs with credentials,
  hardcoded Bearer tokens, PEM private-key blocks, high-entropy Base64 blobs,
  hex key material (entropy-scored), generic `password=`/`api_key=` literals.
- **Crypto usage**: `SecretKeySpec` built from string literals, static IVs
  (`IvParameterSpec`), weak ciphers/modes (`DES`, `RC4`, `ECB`).
- **Endpoints**: every URL / bare domain / IPv4 / email found in sources, resources
  and native-library strings (ASCII **and UTF-16LE**) - classified into backend,
  analytics/trackers, ads, push, cloud, payments, social, and "unknown (verify)".
  Cleartext-HTTP, Firebase DB and S3 flagged. False-positive filters drop
  `java.*`/`androidx.*` class names, `r.id` tokens and version-string/OID "IPs".
- **Permissions**: full manifest classification with risk notes and
  surveillance-combination flags (SMS + contacts, overlay + installer,
  accessibility service, etc.).
- **Code risks**: trust-all SSL / empty `checkServerTrusted`, `HostnameVerifier`
  returning true, WebView file/JS access & JS bridges, `DexClassLoader` dynamic
  loading, `Runtime.exec`, SQL string-concatenation, world-readable files,
  debuggable manifest.
- **Malware-family verdict** (offline heuristic): SMS/OTP stealer, banking trojan,
  spyware/stalkerware, dropper/loader, scam/fraud, adware, ransomware signal,
  repackaged/modded - with signal evidence, confidence and fraud likelihood.
- **Vulnerable libraries (CVE)**: 27-entry offline version banner database
  (OkHttp, Okio, Glide, Fresco, Jackson-databind, Fastjson, SnakeYAML, Guava,
  commons-text, Log4j, Netty, Bouncy Castle, Tink, Play Core, Cordova,
  OpenSSL, zlib, libpng, expat, SQLite, libcurl, libxml2, FreeType, FFmpeg...).
- **Packer detection**: 360 Jiagu, Bangcle/SecNeo, Ijiami, Tencent Legu, Alibaba
  Mobisec, Baidu, DexProtector and more (native .so + smali signatures).
- **Tamper/patch detection** (ApkPatcher-inspired): Frida gadget, Xposed/LSPosed,
  SandHook, Epic, VirtualXposed, Lucky Patcher, MT/NP Manager markers - this build
  appears modified after release.
- **Signing certificate**: v1/v2/v3 scheme detection (apksigner), DER extraction via a
  built-in APK Signing Block parser plus openssl, key size, expiry, debug-key detection.
- **Manifest intel**: deep links (`scheme://host`), exported components (with
  permission check), network security config reference.
- **Frameworks**: Flutter, React Native, Jetpack Compose, Unity, Unreal, Cordova,
  Xamarin fingerprints.
- **Trackers/SDKs**: 30+ fingerprints (AdMob, Facebook, AppsFlyer, Adjust, Branch,
  OneSignal, Crashlytics, Pangle/ByteDance, Tencent, Unity Ads, ...).
- **Behavior map**: sensitive sources -> code behaviors -> network destinations.
- **Risk score**: weighted 0-100 score with A-F grade and per-group breakdown.

## v2 tools & workflows

- **Fast / Deep scan modes** - fast skips apktool resource decode (~30-40% faster).
- **SHA-256 cache** - re-uploading the same APK returns the stored report instantly.
- **Scan from URL** - paste a direct .apk/.xapk download link (private/LAN URLs blocked).
- **Scan diff** - compare any two stored reports: new permissions, hosts, trackers,
  CVEs, findings and score change. Instant, no re-scan.
- **Source browser** - browse the decompiled jadx/apktool tree, grep with text or
  regex, view files, download everything as `source.zip`.
- **Tools page** - server URLs, Wi-Fi and QR sharing, storage stats, cache controls.
- **PWA** - installable ("Add to Home screen") on the phone.
- **OpenAPI docs** at `/docs` (30 endpoints).
- **Optional AI layer (Gemini)** - verdict card, smart triage, per-finding "Why?",
  chat with the report, code deep-dive, Hindi summary, investigation case file.
  Key comes from the `GEMINI_API_KEY` environment variable only; responses cached
  on disk; everything works 100% offline without it.

## Architecture

```
upload (.apk/.apks/.xapk) or URL
   |
   v
main.py (FastAPI)  -- SHA cache check -> background job, progress polling
   |
   v
decompiler.py   (fast mode: skip apktool)
   |- .apks/.xapk -> base.apk extraction
   |- aapt dump badging        (package, version, permissions)
   |- apksigner verify         (v1/v2/v3 schemes, digests)
   |- APK Signing Block parser + openssl  (cert details)
   |- jadx --no-res            (DEX -> Java sources)
   |- apktool d                (resources, manifest, smali)
   v
scanner.py + rules.py + verdict.py
   |- line-by-line regex engine over all text files (60+ rules)
   |- ASCII + UTF-16 strings-scan over native libraries / binaries
   |- CVE banner matching, packer/tamper signatures, FP filters
   |- endpoint classification & dedupe, behavior map
   |- permission risk analysis, tracker fingerprints
   |- malware-family verdict + weighted score (A-F)
   v
report.html (verdict, CVEs, behavior map, AI panel, filters, print/PDF)
   + report.json (machine readable) + /browse source viewer + /diff compare
```

## Quick start (local)

```bash
docker build -t apk-analyzer .
docker run --rm -p 8000:8000 -e PORT=8000 apk-analyzer
# open http://localhost:8000
```

Or with docker compose / on Render - see [DEPLOY_RENDER.md](DEPLOY_RENDER.md).
For phones (8 GB RAM recommended) - see [TERMUX.md](TERMUX.md).

## API

| Method | Path | Description |
|---|---|---|
| POST | `/analyze` | multipart `file`, optional `mode` (fast/deep), `refresh` |
| POST | `/analyze_url` | form `url`, `mode` - download & scan |
| GET | `/analysis/{id}` | progress page |
| GET | `/api/analysis/{id}` | job status JSON (poll while running) |
| GET | `/report/{id}` | HTML report |
| GET | `/api/report/{id}` | report JSON |
| GET | `/api/report/{id}/download` | JSON download |
| GET | `/history` | recent scans |
| GET | `/diff` + `/diff/{a}/{b}` | compare two stored scans |
| GET | `/browse/{id}` | decompiled source browser |
| GET | `/api/browse/{id}/ls` `/file` `/search` | tree / file / grep JSON |
| GET | `/browse/{id}/source.zip` | decompiled sources download |
| GET | `/tools` + `/tools/qr.svg` | system page + QR share |
| POST | `/api/tools/clear-cache` `/clear-ai-cache` | cache controls |
| POST | `/api/ai/verdict` `/triage` `/hindi` `/casefile` `/chat` `/explain` `/code` | AI layer (optional) |
| GET | `/docs` | OpenAPI/Swagger UI |
| GET | `/healthz` | health check |

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `DATA_DIR` | `/tmp/apk-analyzer` | uploads / reports / workdirs / caches |
| `MAX_UPLOAD_MB` | `300` | upload (and URL-fetch) size limit |
| `MAX_CONCURRENT_SCANS` | `1` | parallel analysis slots |
| `TOOL_TIMEOUT_MIN` | `30` | per-tool timeout (jadx/apktool) |
| `JAVA_MAX_HEAP` | `1024m` | JVM heap for jadx/apktool |
| `RETENTION_HOURS` | `24` | report retention before auto-delete |
| `SCAN_MODE` | `deep` | default scan mode (`fast` or `deep`) |
| `CACHE_ENABLED` | `1` | SHA-256 instant re-scan cache |
| `GEMINI_API_KEY` | *(unset)* | optional AI layer key (env only, never stored) |
| `AI_MODEL` | `gemini-2.5-flash` | preferred Gemini model (fallback chain included) |
| `AI_FEATURES` | `1` | set `0` to hard-disable the AI layer |
| `ALLOW_PRIVATE_URLS` | `0` | allow URL scans of LAN/private addresses |
| `FETCH_TIMEOUT_SEC` | `300` | URL-download timeout |

## Notes & limitations

- **Static analysis only**: no emulation/dynamic analysis; encrypted or packed
  (360 Jiagu, SecNeo, Ijiami...) payloads hide from jadx - packers are still
  reported so you know the findings are incomplete.
- **The verdict engine is heuristic** - it classifies behavior patterns, it does not
  prove malware. Check the listed signals against the findings evidence.
- **CVE matching is banner-based** - a miss does not mean safe; check the evidence.
- **AI is opt-in**: nothing is sent anywhere unless `GEMINI_API_KEY` is set AND you
  click an AI button. Do not enable AI on a public tunnel - visitors would spend
  your quota.
- Reports/workdirs auto-delete after `RETENTION_HOURS` (AI/SHA caches after 7 days).
- DNS/HTTP requests are **not** made to any discovered endpoint; scanning is offline.

## Legal / ethical use

This tool is for analyzing APKs you own or are authorized to audit (your releases,
security reviews, fraud investigation). Do not use it against apps you have no right
to examine, and do not redistribute decompiled code.
