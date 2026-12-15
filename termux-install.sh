#!/data/data/com.termux/files/usr/bin/bash
# termux-install.sh - one-shot setup for APK Security Analyzer on Termux (Android)
# Usage:  pkg install -y git && git clone https://github.com/newsetupbyunknown/apk-analyzer && cd apk-analyzer && bash termux-install.sh

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; YEL='\033[1;33m'; NC='\033[0m'
step() { echo -e "${CYAN}==> $1${NC}"; }
ok()   { echo -e "${GREEN}  OK: $1${NC}"; }
warn() { echo -e "${YEL}  WARN: $1${NC}"; }

# ---------- 1. base packages ----------
step "1/6 Upgrading all packages first (fixes 'libcrypto not found' errors)"
pkg update -y || true
pkg upgrade -y || warn "upgrade had issues - if a tool says 'CANNOT LINK EXECUTABLE', run: pkg upgrade -y"
step "Installing base packages (python, java 17, apktool, cloudflared...)"
pkg install -y python git unzip curl openssl cloudflared || exit 1
pkg install -y openjdk-17 || { warn "openjdk-17 failed - make sure Termux is from F-Droid/GitHub, not Play Store"; exit 1; }
pkg install -y apktool   || warn "apktool unavailable - app resources will be skipped, scan still works"
pkg install -y aapt      || warn "aapt unavailable - badging info will be skipped, scan still works"
ok "base packages"

# ---------- 2. jadx ----------
step "2/6 Installing jadx 1.5.0"
if [ ! -x "$HOME/tools/jadx/bin/jadx" ]; then
  mkdir -p "$HOME/tools"
  curl -fL --retry 3 -o "$HOME/jadx.zip" https://github.com/skylot/jadx/releases/download/v1.5.0/jadx-1.5.0.zip || exit 1
  rm -rf "$HOME/tools/jadx"
  mkdir -p "$HOME/tools/jadx"
  unzip -q "$HOME/jadx.zip" -d "$HOME/tools/jadx"
  rm -f "$HOME/jadx.zip"
fi
chmod +x "$HOME/tools/jadx/bin/jadx" 2>/dev/null || true
ok "jadx at ~/tools/jadx"

# ---------- 3. env vars ----------
step "3/6 Writing environment defaults to ~/.bashrc"
grep -q "APK-ANALYZER-ENV" "$HOME/.bashrc" 2>/dev/null || cat >> "$HOME/.bashrc" <<'EOF'

# ---- APK-ANALYZER-ENV ----
export PATH="$HOME/tools/jadx/bin:$PATH"
# 4 GB RAM phone: 1500m | 6-8 GB RAM: 2g | 12 GB+: 3g
export JAVA_MAX_HEAP=1500m
export TOOL_TIMEOUT_MIN=30
export MAX_UPLOAD_MB=300
export RETENTION_HOURS=24
export DATA_DIR="$HOME/apk-analyzer-data"
EOF
ok "bashrc updated"

# ---------- 4. code ----------
step "4/6 Fetching app code (this directory)"
cd "$(dirname "$0")"
ok "code at $(pwd)"

# ---------- 5. python deps ----------
step "5/6 Installing python dependencies (fastapi, uvicorn, jinja2...)"
pip install --upgrade pip >/dev/null 2>&1 || true
# Termux has no prebuilt wheels for uvicorn[standard]'s C extensions (uvloop,
# httptools, watchfiles) - pip would compile them for 10+ minutes on the phone.
# Plain uvicorn (h11, pure Python) works exactly the same for this app.
pip install "fastapi==0.115.6" "uvicorn==0.34.0" "python-multipart==0.0.20" "jinja2==3.1.5" "qrcode==8.2" "httpx==0.28.1" || exit 1
ok "python deps"

# ---------- 6. tool check ----------
step "6/6 Tool check"
for t in python java jadx apktool aapt openssl cloudflared; do
  if command -v "$t" >/dev/null 2>&1; then ok "$t found"; else warn "$t NOT found (non-fatal)"; fi
done

echo
echo -e "${GREEN}==========================================================${NC}"
echo " Setup complete!"
echo
echo " Start the server:"
echo "   termux-wake-lock"
echo "   bash run-termux.sh"
echo
echo " Phone browser:      http://127.0.0.1:8000"
echo " Same Wi-Fi devices: http://<phone-ip>:8000"
echo
echo " Public test link for friends (temporary, no signup):"
echo "   cloudflared tunnel --url http://localhost:8000"
echo "   -> copy the https://....trycloudflare.com URL it prints"
echo -e "${GREEN}==========================================================${NC}"
