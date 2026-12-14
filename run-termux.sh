#!/data/data/com.termux/files/usr/bin/bash
# run-termux.sh - start the APK Security Analyzer server on Termux
# Usage: termux-wake-lock && bash run-termux.sh

export PATH="$HOME/tools/jadx/bin:$PATH"
# Tune by phone RAM: 4 GB -> 1500m | 6-8 GB -> 2g | 12 GB+ -> 3g
export JAVA_MAX_HEAP="${JAVA_MAX_HEAP:-1500m}"
export TOOL_TIMEOUT_MIN="${TOOL_TIMEOUT_MIN:-30}"
export MAX_UPLOAD_MB="${MAX_UPLOAD_MB:-300}"
export RETENTION_HOURS="${RETENTION_HOURS:-24}"
export DATA_DIR="${DATA_DIR:-$HOME/apk-analyzer-data}"

if ! command -v jadx >/dev/null 2>&1; then
  echo "WARN: jadx not on PATH - run termux-install.sh first"
fi

command -v termux-wake-lock >/dev/null 2>&1 && termux-wake-lock
mkdir -p "$DATA_DIR"
cd "$(dirname "$0")"

echo "APK Security Analyzer starting..."
echo "  Local:   http://127.0.0.1:8000"
echo "  LAN:     http://<phone-ip>:8000  (same Wi-Fi)"
echo "  Data:    $DATA_DIR"
echo "  JVM heap: $JAVA_MAX_HEAP"
echo "  Press Ctrl+C to stop."

exec python -m uvicorn main:app --host 0.0.0.0 --port 8000
