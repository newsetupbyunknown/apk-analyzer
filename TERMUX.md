# Running on Termux (Android phone as the server)

Render's free plan gives only 512 MB RAM, so a 40 MB+ APK can exceed the memory
limit and crash the instance. A normal Android phone has 4-12 GB RAM, which is
**more** than the Render free plan - so Termux is a great free way to scan big
APKs. Everything runs on-device, 100% offline.

## Requirements

- Android 8+ on a **64-bit** phone (every phone from ~2018 onwards)
- ~3 GB free storage (jadx + decompiled output of one big APK can be large)
- Termux installed from **F-Droid** or **GitHub releases** - NOT the Play
  Store version (it is outdated and cannot install openjdk-17)

## 1. Install (copy-paste, one time, ~10 minutes)

Open Termux and run:

```bash
pkg install -y git
git clone https://github.com/newsetupbyunknown/apk-analyzer
cd apk-analyzer
bash termux-install.sh
```

The script installs: python, openjdk-17, apktool, aapt, cloudflared, jadx
1.5.0, then the Python dependencies.

## 2. Start the server

```bash
termux-wake-lock
bash run-termux.sh
```

- Phone browser: `http://127.0.0.1:8000`
- Same-Wi-Fi devices (laptop): `http://<phone-ip>:8000`
  (find IP: `ifconfig wlan0` or `termux-wifi-connectioninfo`)

Stop with `Ctrl+C` (or close Termux).

## 3. Share a public test link (Cloudflare quick tunnel)

No signup, no domain needed - the URL is temporary and changes each run:

```bash
# in a SECOND Termux session (swipe left -> New session)
cloudflared tunnel --url http://localhost:8000
```

It prints a URL like `https://random-words-1234.trycloudflare.com` - share
that. It works until you stop the command or the phone sleeps.

For a stable custom link you need a Cloudflare account + your own domain
(named tunnel: `cloudflared tunnel login`, `cloudflared tunnel create ...`).

## 4. Tune the JVM heap to your phone's RAM

`JAVA_MAX_HEAP` is set in `~/.bashrc` (and can be overridden per-run):

| Phone RAM | Recommended `JAVA_MAX_HEAP` |
|---|---|
| 3-4 GB | `1200m` |
| 4-6 GB | `1500m` (default) |
| 8 GB | `2g` |
| 12 GB+ | `3g` |

Bigger heap = bigger APKs scan without dying. A 40 MB APK runs fine with the
default; 150+ MB APKs want 2g+ and patience.

## 5. Keep the phone alive during scans

- `termux-wake-lock` (run-termux.sh already does this) keeps the CPU on
- Disable **battery optimization** for Termux:
  Android Settings -> Apps -> Termux -> Battery -> Unrestricted
- Don't close the Termux app from recents while a scan is running
- Scans heat the phone - normal; plug it in during long scans

## 6. Data & retention

- Uploads/workdirs/reports live in `~/apk-analyzer-data` (set via `DATA_DIR`)
- Reports auto-delete after `RETENTION_HOURS` (default 24) - change it in
  `~/.bashrc` or export it before running
- Uninstalling Termux deletes everything (data never leaves the phone)

## Troubleshooting

| Symptom | Fix |
|---|---|
| `CANNOT LINK EXECUTABLE "git": library "libcrypto.so.N" not found` | Partial upgrade happened - run `pkg upgrade -y` (full upgrade), then retry the clone |
| `openjdk-17` not found | Termux is the Play Store build - reinstall from F-Droid/GitHub |
| `E: unable to locate package aapt` | Harmless - the scan continues; badging info is skipped. Optional: use prebuilt binaries from `rendiix/termux-aapt` on GitHub |
| jadx fails on a big APK | Raise `JAVA_MAX_HEAP` (see table above) and retry |
| Phone kills the server at night | Battery optimization still on - see section 5 |
| Upload very slow from laptop | Use the LAN IP, stay on the same Wi-Fi band (5 GHz) |
| Port already in use | Another app uses 8000: `python -m uvicorn main:app --host 0.0.0.0 --port 8080` |

## 7. Upgrade to v2.0 (new features)

The v2.0 build adds: Fast/Deep scan modes, instant SHA cache, scan-from-URL,
report diff, decompiled source browser, CVE detection, packer/tamper detection,
malware-family verdict, behavior map, Tools page with QR sharing, PWA install and
an optional Gemini AI layer. Upgrade steps (copy-paste):

```bash
cd ~/apk-analyzer
git pull
pip install "qrcode==8.2" "httpx==0.28.1"
```

Then restart the server (`bash run-termux.sh`). Old data in `~/apk-analyzer-data`
stays valid.

### Optional: enable the AI layer (Gemini)

The AI features (verdict card, smart triage, per-finding "Why?", chat, code
deep-dive, Hindi summary, case file) need a Google AI Studio key. The key is read
from an environment variable ONLY - it is never stored in any file, report or the
Git repo:

```bash
nano ~/.bashrc
# scroll to the APK-ANALYZER-ENV block and add one line:
# export GEMINI_API_KEY="paste-your-key-here"
# save (Ctrl+O, Enter, Ctrl+X), then:
source ~/.bashrc
bash run-termux.sh
```

Notes:
- Without a key everything else still works 100% offline.
- AI responses are cached on disk (`~/apk-analyzer-data/ai_cache`) to save quota.
- **Do not enable AI while sharing the public cloudflared link** - visitors would
  spend your Gemini quota. Keep AI for your own localhost use, or clear the AI
  cache from the Tools page as needed.

## Move to a VPS later

The exact same code runs on any Linux VPS with Docker:

```bash
git clone https://github.com/newsetupbyunknown/apk-analyzer && cd apk-analyzer
docker build -t apk-analyzer .
docker run -d --name apk-analyzer -p 443:10000 -e PORT=10000 \
  -v /srv/apk-data:/data --restart unless-stopped apk-analyzer
```

No code changes required - see `DEPLOY_RENDER.md` section 8.
