"""
scanner.py - static analysis engine for decompiled APK contents.

Consumes the output of decompiler.DecompilerPipeline and produces the full
JSON report: findings, endpoint inventory, permission analysis, tracker/SDK
detection, exfiltration assessment and the weighted risk score.

Pure-python, offline. Run once per uploaded APK.
"""

import math
import os
import re
import time
from pathlib import Path

import rules as R
import verdict as VERDICT

# cheap per-line guard so the ~20 vendor secret regexes only run on lines that
# can plausibly contain a credential
SECRET_HINT = re.compile(
    r"sk_live|rk_live|sk_test|glpat-|SG\.|sq0atp|sq0csp|\bEA[A-Za-z0-9]{40,}|ya29\.|"
    r"apps\.googleusercontent\.com|mongodb(?:\+srv)?://|postgres|mysql://|redis://|"
    r"ftp://|Authorization|Bearer |api[_-]?key|secret|password|passwd|pwd|passwd|token",
    re.I)

# --------------------------------------------------------------------------
# configuration
# --------------------------------------------------------------------------
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_WEIGHT = {"critical": 24, "high": 12, "medium": 6, "low": 2, "info": 0}
GROUP_CAPS = {
    "secrets": 40,
    "crypto": 24,
    "network": 16,
    "code_risks": 28,
    "permissions_risks": 20,
    "cert_risks": 15,
    "storage": 6,
}
MAX_FINDINGS_PER_GROUP = 250
RENDER_CAP = 600

TEXT_EXTS = {
    ".java", ".kt", ".kts", ".xml", ".html", ".htm", ".js", ".ts", ".json",
    ".properties", ".txt", ".smali", ".yml", ".yaml", ".csv", ".md", ".gradle",
    ".pro", ".ini", ".cfg", ".conf", ".sf", ".mf", ".sql", ".php", ".py", ".sh",
    ".c", ".cpp", ".h", ".hpp", ".plist", ".svg", ".css", ".scss", ".less",
    ".log", ".list", ".version", ".map", ".webmanifest", ".env", ".jsp",
}
BIN_SCAN_EXT = {".so", ".dex", ".odex", ".vdex", ".bin", ".dat", ".pack", ".arsc"}
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".mp3", ".mp4",
    ".aac", ".ogg", ".wav", ".m4a", ".3gp", ".mkv", ".ttf", ".otf", ".woff",
    ".woff2", ".eot", ".pdf", ".zip", ".jar", ".7z", ".gz", ".tar", ".mpg",
    ".flv", ".webm", ".psd",
}
MAX_TEXT_FILE = 4 * 1024 * 1024
MAX_BIN_FILE = 40 * 1024 * 1024
MAX_BIN_TOTAL = 400 * 1024 * 1024

GROUP_LABELS = {
    "secrets": "Hardcoded secrets & credentials",
    "crypto": "Crypto material (keys / IVs / weak primitives)",
    "network": "Network & cleartext risks",
    "code_risks": "Dangerous code patterns",
    "permissions_risks": "Permission risks",
    "cert_risks": "Signing-certificate risks",
    "storage": "Storage / data handling risks",
}

# --------------------------------------------------------------------------
# knowledge base
# --------------------------------------------------------------------------
KNOWN_HOSTS = [
    # (suffix, label, kind) - most specific first
    ("firebaseinstallations.googleapis.com", "Firebase Installations", "analytics"),
    ("firebasestorage.googleapis.com", "Firebase Storage", "backend"),
    ("app-measurement.com", "Firebase Analytics", "analytics"),
    ("firebaseio.com", "Firebase Realtime Database", "backend"),
    ("firebasedatabase.app", "Firebase Realtime Database", "backend"),
    ("firebaseapp.com", "Firebase hosting", "backend"),
    ("web.app", "Firebase hosting", "backend"),
    ("crashlytics.com", "Crashlytics", "crash"),
    ("google-analytics.com", "Google Analytics", "analytics"),
    ("analytics.google.com", "Google Analytics 4", "analytics"),
    ("doubleclick.net", "Google Ads (DoubleClick)", "ads"),
    ("googlesyndication.com", "Google AdMob", "ads"),
    ("googleadservices.com", "Google Ads", "ads"),
    ("fcm.googleapis.com", "Firebase Cloud Messaging", "push"),
    ("mtalk.google.com", "FCM socket", "push"),
    ("android.clients.google.com", "Google Play services", "google"),
    ("play.google.com", "Google Play Store", "store"),
    ("app-measurement.googleapis.com", "Firebase Analytics", "analytics"),
    ("storage.googleapis.com", "Google Cloud Storage", "cloud"),
    ("appspot.com", "Google App Engine", "cloud"),
    ("gstatic.com", "Google static CDN", "google"),
    ("googleapis.com", "Google APIs", "google"),
    ("google.com", "Google", "google"),
    ("android.com", "Google Android", "google"),
    ("youtube.com", "YouTube", "social"),
    ("ytimg.com", "YouTube CDN", "social"),
    ("graph.facebook.com", "Facebook Graph API", "social"),
    ("facebook.net", "Facebook SDK", "analytics"),
    ("facebook.com", "Facebook", "social"),
    ("fbcdn.net", "Facebook CDN", "social"),
    ("instagram.com", "Instagram", "social"),
    ("whatsapp.com", "WhatsApp", "social"),
    ("api.twitter.com", "Twitter API", "social"),
    ("twitter.com", "Twitter/X", "social"),
    ("x.com", "Twitter/X", "social"),
    ("twimg.com", "Twitter CDN", "social"),
    ("telegram.org", "Telegram", "social"),
    ("t.me", "Telegram", "social"),
    ("appsflyer.com", "AppsFlyer attribution", "analytics"),
    ("adjust.com", "Adjust attribution", "analytics"),
    ("branch.io", "Branch deep links", "analytics"),
    ("amplitude.com", "Amplitude analytics", "analytics"),
    ("mixpanel.com", "Mixpanel analytics", "analytics"),
    ("sentry.io", "Sentry crash reporting", "crash"),
    ("bugsnag.com", "Bugsnag crash reporting", "crash"),
    ("onesignal.com", "OneSignal push", "push"),
    ("clevertap.com", "CleverTap analytics", "analytics"),
    ("flurry.com", "Flurry analytics", "analytics"),
    ("umeng.com", "Umeng analytics", "analytics"),
    ("applovin.com", "AppLovin ads", "ads"),
    ("unityads.unity3d.com", "Unity Ads", "ads"),
    ("unity3d.com", "Unity", "ads"),
    ("vungle.com", "Vungle ads", "ads"),
    ("ironsrc.com", "ironSource ads", "ads"),
    ("inmobi.com", "InMobi ads", "ads"),
    ("mopub.com", "MoPub ads", "ads"),
    ("chartboost.com", "Chartboost ads", "ads"),
    ("startapp.com", "StartApp ads", "ads"),
    ("tapjoy.com", "Tapjoy ads", "ads"),
    ("adcolony.com", "AdColony ads", "ads"),
    ("bytedance.com", "ByteDance / Pangle ads", "ads"),
    ("snssdk.com", "ByteDance / TikTok", "ads"),
    ("kuaishou.com", "Kwai ads", "ads"),
    ("ironsource", "ironSource ads", "ads"),
    ("amazonaws.com", "AWS (S3 / cloud)", "cloud"),
    ("amazoncognito.com", "AWS Cognito", "cloud"),
    ("cloudfront.net", "AWS CloudFront CDN", "cloud"),
    ("azurewebsites.net", "Azure App Service", "cloud"),
    ("blob.core.windows.net", "Azure Blob Storage", "cloud"),
    ("razorpay.com", "Razorpay", "payment"),
    ("paytm.com", "Paytm", "payment"),
    ("phonepe.com", "PhonePe", "payment"),
    ("paypal.com", "PayPal", "payment"),
    ("stripe.com", "Stripe", "payment"),
    ("cashfree.com", "Cashfree", "payment"),
    ("juspay.in", "Juspay", "payment"),
    ("github.com", "GitHub", "reference"),
    ("githubusercontent.com", "GitHub raw", "reference"),
    ("apache.org", "Apache", "reference"),
    ("w3.org", "W3C", "reference"),
    ("schemas.android.com", "Android schema", "reference"),
    ("xmlpull.org", "XMLPull", "reference"),
    ("json-schema.org", "JSON schema", "reference"),
    ("openssl.org", "OpenSSL", "reference"),
    ("gnu.org", "GNU", "reference"),
    ("kotlinlang.org", "Kotlin docs", "reference"),
    ("jetbrains.com", "JetBrains", "reference"),
    ("json.org", "JSON docs", "reference"),
    ("example.com", "Example (documentation)", "reference"),
    ("example.org", "Example (documentation)", "reference"),
    ("example.net", "Example (documentation)", "reference"),
    ("adobe.com", "Adobe", "reference"),
]

KIND_LABEL = {
    "backend": "API / backend endpoints",
    "analytics": "Analytics / tracking",
    "crash": "Crash reporting",
    "ads": "Ad networks",
    "social": "Social media",
    "push": "Push messaging",
    "cloud": "Cloud storage / hosting",
    "google": "Google services",
    "payment": "Payment services",
    "store": "App stores",
    "unknown": "Unknown endpoints (verify manually)",
    "reference": "Reference / documentation (noise)",
    "dev": "Local / development",
}
KIND_ORDER = ["backend", "analytics", "ads", "push", "crash", "social", "payment",
              "cloud", "google", "store", "unknown", "dev", "reference"]

TRACKER_PKGS = [
    ("com/google/android/gms/ads", "Google AdMob", "Ads"),
    ("com/google/ads", "Google Ads SDK (legacy)", "Ads"),
    ("com/google/android/gms/measurement", "Google Analytics (Firebase)", "Analytics"),
    ("com/google/firebase", "Firebase SDK", "Analytics/Push"),
    ("com/facebook", "Facebook SDK (Meta)", "Analytics/Social"),
    ("com/appsflyer", "AppsFlyer", "Attribution"),
    ("com/adjust", "Adjust", "Attribution"),
    ("io/branch", "Branch.io", "Attribution"),
    ("com/amplitude", "Amplitude", "Analytics"),
    ("com/mixpanel", "Mixpanel", "Analytics"),
    ("io/sentry", "Sentry", "Crash"),
    ("com/crashlytics", "Crashlytics", "Crash"),
    ("com/onesignal", "OneSignal", "Push"),
    ("com/clevertap", "CleverTap", "Analytics"),
    ("com/flurry", "Flurry", "Analytics"),
    ("com/umeng", "Umeng", "Analytics"),
    ("com/unity3d/ads", "Unity Ads", "Ads"),
    ("com/applovin", "AppLovin", "Ads"),
    ("com/vungle", "Vungle", "Ads"),
    ("com/ironsrc", "ironSource", "Ads"),
    ("com/inmobi", "InMobi", "Ads"),
    ("com/mopub", "MoPub", "Ads"),
    ("com/chartboost", "Chartboost", "Ads"),
    ("com/startapp", "StartApp", "Ads"),
    ("com/tapjoy", "Tapjoy", "Ads"),
    ("com/bytedance", "ByteDance / Pangle", "Ads"),
    ("com/kuaishou", "Kwai", "Ads"),
    ("com/tencent", "Tencent SDK", "Analytics/Social"),
    ("com/scottyab", "Secure-preferences lib", "Security lib"),
    ("net/fortuna/ical4j", "iCal4j", "Library"),
]

# permission -> (group, note, risk points)
PERMISSION_INFO = {
    "android.permission.READ_SMS": ("dangerous", "Read all SMS messages (OTP theft, financial snooping)", 4),
    "android.permission.SEND_SMS": ("dangerous", "Send SMS silently (premium-rate / phishing abuse)", 4),
    "android.permission.RECEIVE_SMS": ("dangerous", "Intercept incoming SMS (OTP interception)", 4),
    "android.permission.RECEIVE_MMS": ("dangerous", "Receive MMS messages", 2),
    "android.permission.READ_CALL_LOG": ("dangerous", "Read the full call history", 3),
    "android.permission.WRITE_CALL_LOG": ("dangerous", "Modify the call history", 2),
    "android.permission.CALL_PHONE": ("dangerous", "Dial numbers without user action", 3),
    "android.permission.READ_CONTACTS": ("dangerous", "Read the entire contact list", 3),
    "android.permission.WRITE_CONTACTS": ("dangerous", "Modify contacts", 2),
    "android.permission.READ_PHONE_STATE": ("dangerous", "Read phone identity (IMEI, call state)", 2),
    "android.permission.RECORD_AUDIO": ("dangerous", "Record microphone audio", 4),
    "android.permission.CAMERA": ("dangerous", "Take pictures / record video", 3),
    "android.permission.ACCESS_FINE_LOCATION": ("dangerous", "Precise GPS location", 3),
    "android.permission.ACCESS_COARSE_LOCATION": ("dangerous", "Approximate location", 2),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("dangerous", "Track location even when app is not in use", 5),
    "android.permission.READ_EXTERNAL_STORAGE": ("dangerous", "Read shared storage files", 2),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("dangerous", "Write shared storage files", 1),
    "android.permission.READ_MEDIA_IMAGES": ("dangerous", "Read photos", 2),
    "android.permission.READ_MEDIA_VIDEO": ("dangerous", "Read videos", 2),
    "android.permission.READ_MEDIA_AUDIO": ("dangerous", "Read audio files", 2),
    "android.permission.READ_CALENDAR": ("dangerous", "Read calendar events", 2),
    "android.permission.WRITE_CALENDAR": ("dangerous", "Modify calendar events", 2),
    "android.permission.BODY_SENSORS": ("dangerous", "Read body-sensor data", 3),
    "android.permission.ACTIVITY_RECOGNITION": ("dangerous", "Detect physical activity", 2),
    "android.permission.GET_ACCOUNTS": ("dangerous", "List device accounts", 2),
    "android.permission.ANSWER_PHONE_CALLS": ("dangerous", "Answer incoming calls", 2),
    "android.permission.READ_PHONE_NUMBERS": ("dangerous", "Read phone numbers", 1),
    "android.permission.PROCESS_OUTGOING_CALLS": ("dangerous", "Monitor outgoing calls", 4),
    "android.permission.ADD_VOICEMAIL": ("dangerous", "Add voicemails", 1),
    "android.permission.USE_SIP": ("dangerous", "SIP/VoIP calling", 1),
    "android.permission.BLUETOOTH_SCAN": ("dangerous", "Scan nearby Bluetooth devices", 1),
    "android.permission.BLUETOOTH_CONNECT": ("dangerous", "Connect to Bluetooth devices", 1),
    "android.permission.POST_NOTIFICATIONS": ("dangerous", "Post notifications", 0),
    "android.permission.SYSTEM_ALERT_WINDOW": ("special", "Draw overlays over other apps (tapjacking / overlay fraud vector)", 4),
    "android.permission.WRITE_SETTINGS": ("special", "Change system settings", 3),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("special", "Install other APKs (dropper / sideload vector)", 5),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("special", "All-files access (read everything on storage)", 5),
    "android.permission.QUERY_ALL_PACKAGES": ("special", "See every installed app (profiling)", 3),
    "android.permission.PACKAGE_USAGE_STATS": ("special", "App-usage statistics (behaviour profiling)", 3),
    "android.permission.ACCESS_NOTIFICATION_POLICY": ("special", "Do-not-disturb control", 1),
    "android.permission.READ_LOGS": ("special", "Read system logs (may leak sensitive data)", 4),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("special", "Auto-start after boot (persistence)", 2),
    "android.permission.FOREGROUND_SERVICE": ("special", "Persistent foreground services", 1),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": ("special", "Escape battery optimization (persistence)", 2),
    "android.permission.MODIFY_PHONE_STATE": ("special", "Modify phone state (privileged)", 5),
    "android.permission.BIND_DEVICE_ADMIN": ("special", "Device-admin rights (lock/wipe device - ransomware vector)", 6),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("special", "Accessibility service (reads screen, automates clicks - common banking-trojan capability)", 6),
    "android.permission.INSTALL_PACKAGES": ("signature", "Silently install packages (system-only)", 6),
    "android.permission.READ_PRIVILEGED_PHONE_STATE": ("signature", "Privileged phone-state access", 3),
}

# --------------------------------------------------------------------------
# regexes
# --------------------------------------------------------------------------
RE_URL = re.compile(r'https?://[A-Za-z0-9._~:/?#\[\]@!$&\'()*+,;=%\-]{4,}')
RE_DOMAIN = re.compile(
    r'(?<![\w@:.])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+'
    r'(?:com|org|net|io|xyz|info|in|co|me|app|dev|ai|cn|ru|uk|us|de|fr|jp|kr|br|'
    r'id|nl|se|no|es|it|ca|au|tv|cc|mobi|site|online|top|club|live|space|pro|'
    r'biz|shop|store|tech|cloud|link|one|plus|page|fun|vip|my|tk|ml|ga|cf|gq|'
    r'vn|th|sg|hk|tw|tr|ir|il|pl|cz|sk|hu|ro|bg|ua|lt|lv|ee|rs|hr|at|ch|be|pt|'
    r'gr|ie|nz|za|ng|ke|eg|sa|ae|pk|bd|lk|np|mx|ar|cl|co\.in|co\.uk|com\.au)\b',
    re.I,
)
RE_IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
RE_B64 = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')
RE_HEX = re.compile(r'\b[a-fA-F0-9]{32,64}\b')
RE_AWS = re.compile(r'\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b')
RE_GKEY = re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b')
RE_JWT = re.compile(r'\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b')
RE_SLACK = re.compile(r'\bxox[baprs]-[0-9A-Za-z\-]{10,}\b')
RE_MAILGUN = re.compile(r'\bkey-[0-9a-fA-F]{32}\b')
RE_TG = re.compile(r'(?:https?://api\.telegram\.org/bot|bot)(\d{5,}:[A-Za-z0-9_\-]{30,})')
RE_DC = re.compile(r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+')
RE_PRIVKEY = re.compile(r'-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----')
RE_PUBLICKEY = re.compile(r'-----BEGIN (?:RSA |EC )?PUBLIC KEY-----|-----BEGIN CERTIFICATE-----')

RE_SECRETKeySpec = re.compile(r'new\s+SecretKeySpec\s*\(\s*(.+?)\s*,\s*"([A-Za-z0-9_/]+)"')
RE_IvParameterSpec = re.compile(r'new\s+IvParameterSpec\s*\(\s*("[^"]{4,}"|[^,()]{1,80}?)')
RE_CIPHER = re.compile(r'Cipher\.getInstance\s*\(\s*"([^"]+)"')

SENSITIVE_LINE_KW = ("secret", "password", "apikey", "api_key", "token", "aes",
                     "des", "rsa", "encrypt", "decrypt", "key", "iv", "salt",
                     "credential", "auth")

ALPHABET_HINT = "abcdefghijklmnopqrstuvwxyz"

TLD_DOT_HOSTS = set()

URL_NOISE_TAIL = (
    "schemas.android.com", "w3.org", "xmlpull.org", "xml.apache.org",
    "json-schema.org", "json.org", "gnu.org", "openssl.org",
    "apache.org/licenses", "sourceforge.net", "adobe.com", "ns.adobe.com",
)


def shannon_entropy(s):
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def classify_host(host):
    h = host.lower().lstrip(".")
    if h.endswith(("schemas.android.com", "ns.adobe.com")):
        return "Android schema (noise)", "reference"
    for suffix, label, kind in KNOWN_HOSTS:
        if h == suffix or h.endswith("." + suffix):
            return label, kind
    private = (
        h.startswith("10.")
        or h.startswith("192.168.")
        or h.startswith("127.")
        or re.match(r"^172\.(1[6-9]|2\d|3[01])\.", h)
    )
    if private:
        return "Local / private address", "dev"
    return "Unknown endpoint", "unknown"


# --------------------------------------------------------------------------
# collectors
# --------------------------------------------------------------------------
class Collector:
    """Aggregates findings with global de-duplication and per-group caps."""

    def __init__(self):
        self.items = []
        self.seen = {}
        self.counts = {}
        self.truncated = {}

    def add(self, group, category, severity, title, value, file=None, line=None,
            context=None, note="", norm=None):
        key = (group, category, norm if norm is not None else value)
        if key in self.counts:
            self.counts[key] += 1
            return
        n = sum(1 for i in self.items if i["group"] == group)
        if n >= MAX_FINDINGS_PER_GROUP:
            self.truncated[group] = self.truncated.get(group, 0) + 1
            return
        self.counts[key] = 1
        item = {
            "group": group,
            "category": category,
            "severity": severity,
            "title": title,
            "value": (value or "")[:300],
            "file": file,
            "line": line,
            "count": 1,
            "context": (context or "")[:240],
            "note": note,
            "_key": key,
        }
        self.items.append(item)

    def finalize(self):
        for item in self.items:
            item["count"] = self.counts.get(item.pop("_key"), 1)
        order = {"secrets": 0, "crypto": 1, "code_risks": 2, "cert_risks": 3,
                 "permissions_risks": 4, "network": 5, "storage": 6}
        self.items.sort(key=lambda f: (order.get(f["group"], 9), SEV_ORDER.get(f["severity"], 9)))
        return self.items


class EndpointStore:
    """Endpoint inventory grouped by classification."""

    KIND_ORDER = ["backend", "analytics", "ads", "push", "crash", "social",
                  "payment", "cloud", "google", "store", "unknown", "dev", "reference"]

    def __init__(self):
        self.by_key = {}

    def add(self, value, host, file=None, line=None, scheme=None):
        host = (host or "").lower()
        if not host:
            return
        label, kind = classify_host(host)
        norm_value = value.rstrip("/").split("?")[0][:200]
        key = (kind, norm_value)
        item = self.by_key.get(key)
        if item:
            item["count"] += 1
            if len(item["files"]) < 5 and file and file not in item["files"]:
                item["files"].append(file)
            if scheme == "http" and item["scheme"] != "http":
                item["scheme"] = "http"
        else:
            self.by_key[key] = {
                "value": value[:300],
                "host": host,
                "label": label,
                "kind": kind,
                "file": file,
                "line": line,
                "scheme": scheme,
                "count": 1,
                "files": [file] if file else [],
            }

    def finalize(self):
        groups = {}
        for item in self.by_key.values():
            groups.setdefault(item["kind"], []).append(item)
        out = []
        for kind in self.KIND_ORDER:
            items = groups.pop(kind, None)
            if not items:
                continue
            items.sort(key=lambda x: -x["count"])
            out.append({"kind": kind, "label": KIND_LABEL.get(kind, kind), "items": items[:300]})
        for kind, items in groups.items():  # anything unexpected
            out.append({"kind": kind, "label": KIND_LABEL.get(kind, kind), "items": items[:300]})
        return out


# --------------------------------------------------------------------------
# file scanning
# --------------------------------------------------------------------------
class Scanner:
    def __init__(self, pipeline, progress_cb=None):
        self.p = pipeline
        self.cb = progress_cb or (lambda pct, msg: None)
        self.collector = Collector()
        self.endpoints = EndpointStore()
        self.relpaths = set()
        self.stats = {
            "text_files_scanned": 0,
            "binary_files_scanned": 0,
            "binary_bytes_scanned": 0,
            "skipped_files": 0,
            "urls_found": 0,
            "domains_found": 0,
            "ips_found": 0,
            "scan_seconds": 0,
        }
        self.stats["emails_found"] = 0
        self.stats["utf16_strings"] = 0
        self.stats["cve_hits"] = 0
        self.cleartext_hits = []
        self.bin_budget = MAX_BIN_TOTAL
        self.emails = {}
        self.cve_hits = {}
        self.pkg_markers = {}      # packer family -> [evidence]
        self.tamper_markers = {}   # tamper name -> [evidence]
        self.manifest_intel = {"deep_links": [], "exported": [], "nsc": None,
                               "exported_count": 0}
        self.packers_found = []
        self.tamper_found = []
        self.frameworks_found = []
        self.cve_list = []
        self.verdict = {}
        self.behavior_map = {"sources": [], "behaviors": [], "destinations": [],
                             "edges": [], "note": ""}

    # ---------------- entry point ----------------
    def run(self):
        t0 = time.time()
        roots = []
        if self.p.get("jadx_dir") and Path(self.p["jadx_dir"]).is_dir():
            roots.append(("jadx", Path(self.p["jadx_dir"])))
        if self.p.get("apktool_dir") and Path(self.p["apktool_dir"]).is_dir():
            roots.append(("apktool", Path(self.p["apktool_dir"])))

        total_roots = len(roots)
        for i, (label, root) in enumerate(roots):
            self.cb(60 + int(30 * i / max(1, total_roots)), "Scanning %s tree..." % label)
            self._walk(label, root)

        self.cb(92, "Finalizing endpoint inventory & scoring")
        self._post_scan_findings()
        findings = self.collector.finalize()
        endpoints = self.endpoints.finalize()
        self.stats["scan_seconds"] = round(time.time() - t0, 1)
        return findings, endpoints, self.stats

    # ---------------- walking ----------------
    def _walk(self, label, root):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for fn in sorted(filenames):
                path = Path(dirpath) / fn
                ext = path.suffix.lower()
                rel = "%s/%s" % (label, str(path.relative_to(root)))
                self.relpaths.add(rel)
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                if ext in SKIP_EXTS or size == 0:
                    self.stats["skipped_files"] += 1
                    continue
                if size > MAX_TEXT_FILE and ext not in BIN_SCAN_EXT:
                    self.stats["skipped_files"] += 1
                    continue
                if ext in TEXT_EXTS or (ext == "" and size <= MAX_TEXT_FILE):
                    try:
                        content = path.read_text(errors="replace")
                    except Exception:
                        continue
                    self.stats["text_files_scanned"] += 1
                    self._scan_text(content, rel, is_manifest=(fn == "AndroidManifest.xml"))
                    self.cb(60, "Scanned %d text files..." % self.stats["text_files_scanned"])
                elif ext in BIN_SCAN_EXT or size <= MAX_BIN_FILE:
                    if self.bin_budget <= 0:
                        self.stats["skipped_files"] += 1
                        continue
                    take = min(size, MAX_BIN_FILE, self.bin_budget)
                    try:
                        blob = path.read_bytes()[:take]
                    except Exception:
                        continue
                    self.bin_budget -= take
                    self.stats["binary_files_scanned"] += 1
                    self.stats["binary_bytes_scanned"] += take
                    self._scan_binary(blob, rel)
                    self.cb(70, "Scanned %d binaries..." % self.stats["binary_files_scanned"])

    # ---------------- text scanning ----------------
    def _scan_text(self, content, rel, is_manifest=False):
        if is_manifest:
            self._manifest_checks(content, rel)
        lines = content.split("\n")
        n_lines = len(lines)
        for lineno, line in enumerate(lines, 1):
            low = line.lower()
            sensitive = any(k in low for k in SENSITIVE_LINE_KW)
            snippet = line.strip()[:240]

            # --- secrets ---
            for m in RE_AWS.finditer(line):
                self.collector.add("secrets", "AWS access key", "critical",
                                   "AWS access key embedded", m.group(0), rel, lineno, snippet,
                                   "AWS key IDs in code mean credentials ship with the APK. Revoke/rotate immediately.")
            for m in RE_GKEY.finditer(line):
                self.collector.add("secrets", "Google API key", "high",
                                   "Google API key embedded (AIza...)", m.group(0), rel, lineno, snippet,
                                   "Unrestricted Google API keys can be abused and billed. Restrict by app identity.")
            for m in RE_JWT.finditer(line):
                self.collector.add("secrets", "JWT token", "high",
                                   "Hardcoded JWT token", m.group(0)[:120], rel, lineno, snippet,
                                   "Embedded tokens are long-lived credentials visible to anyone who unpacks the APK.")
            for m in RE_SLACK.finditer(line):
                self.collector.add("secrets", "Slack token", "high",
                                   "Slack API token embedded", m.group(0), rel, lineno, snippet)
            for m in RE_MAILGUN.finditer(line):
                self.collector.add("secrets", "Mailgun key", "medium",
                                   "Mailgun-style API key", m.group(0), rel, lineno, snippet)
            for m in RE_TG.finditer(line):
                self.collector.add("secrets", "Telegram bot token", "critical",
                                   "Telegram bot token embedded (%s...)" % m.group(0)[:24],
                                   m.group(0)[:100], rel, lineno, snippet,
                                   "Scam/spyware apps exfiltrate OTPs and contacts via Telegram bots. Treat as malicious until proven otherwise.")
            for m in RE_DC.finditer(line):
                self.collector.add("secrets", "Discord webhook", "critical",
                                   "Discord webhook embedded (data exfiltration channel)",
                                   m.group(0)[:100], rel, lineno, snippet,
                                   "Discord webhooks are a common exfiltration channel for stolen data.")
            for m in RE_PRIVKEY.finditer(line):
                self.collector.add("secrets", "Private key block", "critical",
                                   "PEM private key embedded", "-----BEGIN ... PRIVATE KEY-----",
                                   rel, lineno, snippet,
                                   "A full private key ships with the APK - total credential compromise. Remove and rotate.")
            for m in RE_PUBLICKEY.finditer(line):
                self.collector.add("crypto", "Public key / certificate block", "info",
                                   "Embedded public key / certificate", m.group(0)[:60],
                                   rel, lineno, snippet,
                                   "Public keys pinned in code (common for license checks or pinning) - verify ownership.")

            # --- vendor secret patterns (rules.SECRET_PATTERNS_EXTRA, hint-guarded) ---
            if SECRET_HINT.search(low):
                for rx, sev, label, note in R.SECRET_PATTERNS_EXTRA:
                    for m in rx.finditer(line):
                        val = (m.group(1) if m.lastindex else m.group(0)) or m.group(0)
                        self.collector.add("secrets", label, sev, label, val[:160],
                                           rel, lineno, snippet, note)

            # --- email addresses ---
            if "@" in line:
                for m in R.RE_EMAIL.finditer(line):
                    e = m.group(0).lower()
                    if any(n in e for n in R.EMAIL_NOISE):
                        continue
                    self.emails[e] = self.emails.get(e, 0) + 1

            # --- known-vulnerable library versions (hint-guarded) ---
            if R.CVE_HINTS.search(line):
                for entry in R.CVE_DB:
                    for m in entry["find"].finditer(line):
                        ver = next((g for g in m.groups() if g), None)
                        if not ver:
                            continue
                        try:
                            bad = entry["bad"](ver)
                        except Exception:
                            bad = False
                        if not bad:
                            continue
                        key = "%s@%s" % (entry["lib"], ver)
                        if key not in self.cve_hits:
                            self.cve_hits[key] = {
                                "lib": entry["lib"], "version": ver, "cve": entry["cve"],
                                "sev": entry["sev"], "desc": entry["desc"], "fix": entry["fix"],
                                "evidence": [rel],
                            }
                        elif rel not in self.cve_hits[key]["evidence"] and len(self.cve_hits[key]["evidence"]) < 3:
                            self.cve_hits[key]["evidence"].append(rel)

            # --- base64 & hex ---
            for m in RE_B64.finditer(line):
                s = m.group(0)
                start = m.start()
                prev = line[start - 1] if start > 0 else ""
                if prev in ":/.?=&" or s.lower().startswith("eyJ"):
                    continue
                if ALPHABET_HINT in s.lower():
                    continue
                ent = shannon_entropy(s)
                if ent < 4.2 and not (sensitive and len(s) >= 60):
                    continue
                sev = "high" if (ent >= 4.5 and sensitive) else "medium"
                self.collector.add(
                    "secrets" if sensitive else "crypto",
                    "High-entropy Base64 string", sev,
                    "Possible encoded secret (Base64, entropy %.2f)" % ent,
                    s[:140], rel, lineno, snippet,
                    "Long Base64 blobs may hide keys/payloads - decode and verify manually.")
            for m in RE_HEX.finditer(line):
                s = m.group(0)
                start = m.start()
                prev = line[start - 1] if start > 0 else ""
                if prev in ":/.?=&":
                    continue
                ent = shannon_entropy(s)
                if ent < 3.5 and not sensitive:
                    continue
                sev = "high" if sensitive else "low"
                label = "Possible AES key / secret (hex %d chars)" % len(s) if sensitive \
                    else "Hex constant (hash or key?)"
                self.collector.add("crypto", "Hex key material", sev, label,
                                   s[:120], rel, lineno, snippet,
                                   "Verify whether this hex constant is a key, IV or just a hash.")

            # --- crypto usage ---
            for m in RE_SECRETKeySpec.finditer(line):
                arg, alg = m.group(1), m.group(2)
                if arg.startswith('"'):
                    self.collector.add("crypto", "Hardcoded symmetric key", "critical",
                                       "SecretKeySpec built from a string literal (%s)" % alg,
                                       arg[:140], rel, lineno, snippet,
                                       "The AES/secret key is embedded in the APK. Derive keys from user input or keystore instead.")
                else:
                    self.collector.add("crypto", "Symmetric key usage", "info",
                                       "SecretKeySpec usage (%s)" % alg,
                                       line.strip()[:140], rel, lineno, snippet,
                                       "Review where key bytes come from.")
            for m in RE_IvParameterSpec.finditer(line):
                arg = m.group(1)
                if arg.startswith('"'):
                    self.collector.add("crypto", "Hardcoded IV", "high",
                                       "IvParameterSpec built from a string literal (static IV)",
                                       arg[:120], rel, lineno, snippet,
                                       "A static IV with CBC/GCM weakens encryption (pattern analysis, replay). Use a random IV per message.")
            for m in RE_CIPHER.finditer(line):
                alg = m.group(1).upper()
                if "ECB" in alg or alg.startswith(("DES", "RC4", "ARC4", "BLOWFISH")):
                    self.collector.add("crypto", "Weak cipher/mode", "high",
                                       "Weak Cipher.getInstance(\"%s\")" % m.group(1),
                                       m.group(0), rel, lineno, snippet,
                                       "DES/RC4/ECB are broken or trivially breakable. Prefer AES-GCM.")

            # --- code risks ---
            self._code_line_checks(line, low, rel, lineno, snippet)

            # --- network ---
            for m in RE_URL.finditer(line):
                url = m.group(0).rstrip(".,;:)]}'\"\\")
                self._add_endpoint(url, rel, lineno, scheme=url.split(":")[0])
            for m in RE_DOMAIN.finditer(line):
                d = m.group(0).lower().rstrip(".")
                if any(t in d for t in ("android.", "kotlin.")) and d.count(".") >= 3:
                    continue  # java package chain
                _lab, _kind = classify_host(d)
                if _kind == "unknown" and R.is_fp_domain(d):
                    continue  # java/kotlin class name or r.id-style token
                self._add_endpoint(d, rel, lineno, scheme=None, domain_only=True)
            for m in RE_IPV4.finditer(line):
                ip = m.group(0)
                parts = ip.split(".")
                if len(parts) != 4:
                    continue
                try:
                    octs = [int(x) for x in parts]
                except ValueError:
                    continue
                if any(o > 255 for o in octs):
                    continue
                if octs == [0, 0, 0, 0] or octs[0] == 255:
                    continue
                if R.looks_like_version_ip(ip):
                    continue  # version strings / OIDs masquerading as IPs
                self.stats["ips_found"] += 1
                self._add_endpoint(ip, rel, lineno, scheme=None, ip=True)

        self._content_checks(content, rel)

    def _extract_braces(self, content, open_idx):
        """Return body inside braces starting at content[open_idx] == '{'."""
        depth = 0
        for i in range(open_idx, min(len(content), open_idx + 8000)):
            c = content[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return content[open_idx + 1:i]
        return content[open_idx:open_idx + 2000]

    def _content_checks(self, content, rel):
        """Multi-line checks that need method-body context."""
        add = self.collector.add

        def line_of(pos):
            return content[:pos].count("\n") + 1

        if "X509TrustManager" in content:
            for m in re.finditer(r"checkServerTrusted\s*\([^)]*\)\s*\{", content):
                body = self._extract_braces(content, m.end() - 1).strip()
                if not body:
                    add("code_risks", "SSL/TLS", "critical",
                        "Empty checkServerTrusted - all certificates accepted (MITM)",
                        "checkServerTrusted() { }", rel, line_of(m.start()), "",
                        "The app accepts ANY server certificate - traffic can be intercepted and modified silently.")
                elif "throw" not in body and "Exception" not in body:
                    add("code_risks", "SSL/TLS", "high",
                        "checkServerTrusted swallows failures (no exception thrown)",
                        body[:140], rel, line_of(m.start()), "",
                        "Certificate errors are ignored instead of failing closed.")
        if re.search(r"implements\s+[\w.,\s]*HostnameVerifier", content):
            for m in re.finditer(r"verify\s*\([^)]*\)\s*\{", content):
                body = self._extract_braces(content, m.end() - 1)
                if re.search(r"return\s+true", body):
                    add("code_risks", "SSL/TLS", "critical",
                        "HostnameVerifier always returns true (MITM)",
                        body.strip()[:140], rel, line_of(m.start()), "",
                        "Hostname verification disabled - any certificate matches any server.")
        if "onReceivedSslError" in content and re.search(r"\.proceed\s*\(", content):
            add("code_risks", "SSL/TLS", "high",
                "WebView ignores SSL errors (onReceivedSslError -> proceed)",
                "onReceivedSslError ... proceed()", rel,
                line_of(content.find("onReceivedSslError")), "",
                "Certificate errors are bypassed in the WebView.")

        # --- packer / tamper package hints (cheap substring probes) ---
        for fam in R.PACKERS:
            for pkg in fam["packages"]:
                if pkg in content or pkg.replace("/", ".") in content:
                    ev = "%s (%s)" % (rel, pkg)
                    arr = self.pkg_markers.setdefault(fam["family"], [])
                    if ev not in arr:
                        arr.append(ev)
        for ts in R.TAMPER_SIGNATURES:
            ev_arr = None
            for pkg in ts["packages"]:
                if pkg in content or pkg.replace("/", ".") in content:
                    ev_arr = ev_arr or self.tamper_markers.setdefault(ts["name"], [])
                    ev = "%s (%s)" % (rel, pkg)
                    if ev not in ev_arr:
                        ev_arr.append(ev)
            for st in ts["strings"]:
                if st in content:
                    ev_arr = ev_arr or self.tamper_markers.setdefault(ts["name"], [])
                    ev = "%s (string: %s)" % (rel, st)
                    if ev not in ev_arr:
                        ev_arr.append(ev)

    # ---------------- helpers ----------------
    def _add_endpoint(self, value, rel, lineno, scheme=None, domain_only=False, ip=False):
        if domain_only and not ip:
            host = value.lower()
        else:
            mh = re.match(r"[a-zA-Z][a-zA-Z0-9+.\-]*://([^/:?#]+)", value)
            if mh:
                host = mh.group(1).lower()
            elif ip or re.match(r"^\d{1,3}(\.\d{1,3}){3}$", value):
                host = value
            else:
                host = value.lower()
        if not host:
            return
        label, kind = classify_host(host)
        if kind == "reference" and not domain_only:
            low = value.lower()
            if any(t in low for t in URL_NOISE_TAIL):
                return
        if domain_only:
            self.stats["domains_found"] += 1
        elif ip:
            pass
        else:
            self.stats["urls_found"] += 1
        display = value if not domain_only else host
        if len(display) > 300:
            display = display[:300]
        self.endpoints.add(display, host, rel, lineno, scheme=scheme)

    def _code_line_checks(self, line, low, rel, lineno, snippet):
        add = self.collector.add

        def risk(pid, sev, title, note, cat="Dangerous API"):
            add("code_risks", cat, sev, title, line.strip()[:200], rel, lineno, snippet, note)

        if re.search(r'\b(?:DexClassLoader|InMemoryDexClassLoader|PathClassLoader)\s*\(', line):
            risk("dynload", "medium", "Dynamic code loading (DexClassLoader)",
                 "The app loads extra code at runtime - payloads hidden from static analysis are possible.")
        if re.search(r'Runtime\.getRuntime\(\)\s*\.\s*exec\s*\(|new\s+ProcessBuilder\s*\(', line):
            risk("exec", "medium", "Executes OS commands",
                 "Runtime.exec / ProcessBuilder usage - verify what is executed and with what input.")
        if re.search(r'setJavaScriptEnabled\s*\(\s*true\s*\)', line):
            risk("wv_js", "low", "WebView JavaScript enabled",
                 "JavaScript is on in a WebView; combined with remote content this widens attack surface.")
        if re.search(r'setAllowFileAccess(?:FromFileURLs|UniversalAccessFromFileURLs)?\s*\(\s*true\s*\)', line):
            risk("wv_file", "high", "WebView file access enabled",
                 "JavaScript in this WebView can reach local files via file:// URLs (data theft via XSS).")
        if re.search(r'addJavascriptInterface\s*\(', line):
            risk("wv_bridge", "medium", "JavaScript bridge exposed (addJavascriptInterface)",
                 "Java objects are callable from WebView JS - a classic RCE vector on old Android versions.")
        if re.search(r'loadUrl\s*\(\s*"http://(?!127\.0\.0\.1|localhost)', line):
            risk("wv_http", "medium", "WebView loads cleartext HTTP URL",
                 "Remote content fetched over plain HTTP can be modified in transit.")
        if re.search(r'(?:execSQL|rawQuery|rawQueryWithFactory|compileStatement)\s*\([^)]*\+', line):
            risk("sqli", "medium", "Possible SQL injection (string-concatenated query)",
                 "SQL built with '+' - user input may break out of the query.")
        if re.search(r'"\s*(?:select|insert\s+into|update|delete\s+from)[^"\n]{0,120}"\s*\+', line, re.I):
            risk("sqli", "medium", "SQL query assembled with concatenation",
                 "Prefer parameterized queries (? placeholders).")
        if re.search(r'getDeviceId\s*\(|getImei\s*\(|getSerialNumber\s*\(|ANDROID_ID', line):
            risk("deviceid", "low", "Collects device identifiers",
                 "IMEI/serial/Android ID access - device fingerprinting.", cat="Privacy")
        if re.search(r'getPrimaryClip\s*\(', line):
            risk("clip", "low", "Reads the clipboard",
                 "Clipboard contents (copied passwords/OTPs) can be captured.", cat="Privacy")
        if re.search(r'"/system/(x)bin/su"|"/system/bin/su"|Superuser|superuser|RootBeer|test-keys', line):
            risk("root", "info", "Root-detection logic present",
                 "Protective (banking apps) or evasive (malware) depending on context.", cat="Anti-analysis")
        if re.search(r'genymotion|generic_x86|goldfish|qemu\.gles|isEmulator', line, re.I):
            risk("emu", "info", "Emulator-detection logic present",
                 "Anti-analysis measure - common in anti-fraud SDKs and malware.", cat="Anti-analysis")
        if re.search(r'isDebuggerConnected|Debug\.waitForDebugger', line):
            risk("dbg", "info", "Anti-debugging check present",
                 "Detects attached debuggers.", cat="Anti-analysis")
        if re.search(r'trustAllCerts|TrustAll|allowAllHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NaiveTrustManager', line):
            risk("trustall", "critical", "Trust-all SSL validation keyword",
                 "Certificate validation is deliberately disabled - MITM possible.",
                 cat="SSL/TLS")
        if re.search(r'SSLContext\.getInstance\s*\(\s*"(?:SSL|SSLv3|TLSv1\.0)"', line):
            risk("sslctx", "medium", "Outdated TLS protocol requested",
                 "SSLv3/TLS1.0 are deprecated and vulnerable.", cat="SSL/TLS")
        if re.search(r'Log\.(?:d|v|i)\s*\([^)]*(?:password|token|secret|key)', line, re.I):
            risk("logleak", "low", "Sensitive value passed to logs",
                 "Logcat output may leak credentials on device.", cat="Data leakage")
        if re.search(r'MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE', line):
            risk("worldfile", "high", "World-readable file mode",
                 "Files created readable by any app on the device.", cat="Data leakage")
        if re.search(r'getExternalStorageDirectory\s*\(', line):
            risk("extstorage", "low", "Legacy external storage API",
                 "Uses shared storage without scoping - data may be readable by other apps.", cat="Storage")
        if re.search(r'\.execute\s*\(\s*"[^"]{0,80}"\s*,\s*"[^"]{0,80}"', line):
            pass  # placeholder to keep structure; no-op

    def _manifest_checks(self, content, rel):
        add = self.collector.add
        if re.search(r'usesCleartextTraffic\s*=\s*"true"', content):
            add("network", "Cleartext traffic", "high", "App allows cleartext HTTP globally",
                'android:usesCleartextTraffic="true"', rel, 0, "",
                "All HTTP traffic is permitted - interceptable. Use HTTPS + network security config.")
        if re.search(r'android:debuggable\s*=\s*"true"', content):
            add("code_risks", "Debuggable build", "high", "Release manifest is debuggable",
                'android:debuggable="true"', rel, 0, "",
                "Anyone can attach a debugger and read app memory on a real device.")
        if re.search(r'android:allowBackup\s*=\s*"true"', content):
            add("storage", "Backup allowed", "low", "App data included in cloud/adb backups",
                'android:allowBackup="true"', rel, 0, "",
                "Sensitive app data can be extracted via adb backup or auto-backup.")
        exported = len(re.findall(r'android:exported\s*=\s*"true"', content))
        if exported:
            add("code_risks", "Exported components", "low",
                "%d exported components (activities/services/receivers/providers)" % exported,
                "count=%d" % exported, rel, 0, "",
                "Exported components are callable by any app - review for sensitive actions.")
        if re.search(r'BIND_ACCESSIBILITY_SERVICE|android\.accessibilityservice\.AccessibilityService', content):
            add("permissions_risks", "Accessibility service", "high",
                "Registers an accessibility service",
                "AccessibilityService", rel, 0, "",
                "Can read screen contents and auto-click UI - the standard banking-trojan capability.")

        # --- deep-link inventory (intent-filter <data> tags) ---
        deep = set()
        for tag in re.finditer(r'<data\s+([^>]*?)/?>', content):
            attrs = tag.group(1)
            scheme = re.search(r'android:scheme="([^"]+)"', attrs)
            if not scheme:
                continue
            host = re.search(r'android:host="([^"]+)"', attrs)
            deep.add("%s://%s" % (scheme.group(1), host.group(1) if host else "*"))
        if deep:
            self.manifest_intel["deep_links"] = sorted(deep)[:40]

        # --- exported components detail ---
        exported_detail = []
        for m in re.finditer(r'<(activity|activity-alias|service|receiver|provider)\b[^>]*android:name="([^"]+)"[^>]*>', content):
            tag = m.group(0)
            if 'android:exported="true"' in tag:
                exported_detail.append({
                    "kind": m.group(1),
                    "name": m.group(2),
                    "has_permission": 'android:permission=' in tag,
                })
        self.manifest_intel["exported"] = exported_detail[:40]
        self.manifest_intel["exported_count"] = len(exported_detail)

        # --- network security config ---
        nsc = re.search(r'android:networkSecurityConfig="([^"]+)"', content)
        if nsc:
            self.manifest_intel["nsc"] = nsc.group(1)

    @staticmethod
    def _utf16_strings(blob, min_len=8):
        """Extract UTF-16LE printable runs (very common inside classes.dex and
        native Android libraries; invisible to a plain ASCII strings pass)."""
        out = []
        n = len(blob)
        i = 0
        cur = bytearray()
        while i + 1 < n:
            lo, hi = blob[i], blob[i + 1]
            if hi == 0 and 32 <= lo < 127:
                cur.append(lo)
                i += 2
            else:
                if len(cur) >= min_len:
                    out.append(cur.decode("ascii", "ignore"))
                cur = bytearray()
                i += 1  # step one byte to resync
        if len(cur) >= min_len:
            out.append(cur.decode("ascii", "ignore"))
        return out

    def _scan_binary(self, blob, rel):
        text = blob.decode("latin-1", errors="ignore")
        strings = re.findall(r'[\x20-\x7e]{8,}', text)
        u16 = self._utf16_strings(blob)
        if u16:
            self.stats["utf16_strings"] += len(u16)
            strings += u16
        for s in strings:
            for m in RE_AWS.finditer(s):
                self.collector.add("secrets", "AWS access key", "critical",
                                   "AWS access key in binary %s" % Path(rel).name, m.group(0), rel, None, "",
                                   "AWS credentials inside a native library.")
            for m in RE_GKEY.finditer(s):
                self.collector.add("secrets", "Google API key", "high",
                                   "Google API key in binary", m.group(0), rel, None, "")
            for m in RE_PRIVKEY.finditer(s):
                self.collector.add("secrets", "Private key block", "critical",
                                   "PEM private key in binary", m.group(0), rel, None, "")
            for m in RE_JWT.finditer(s):
                self.collector.add("secrets", "JWT token", "high",
                                   "JWT token in binary", m.group(0)[:120], rel, None, "")
            for m in RE_TG.finditer(s):
                self.collector.add("secrets", "Telegram bot token", "critical",
                                   "Telegram bot token in binary", m.group(0)[:100], rel, None, "")
            for m in RE_DC.finditer(s):
                self.collector.add("secrets", "Discord webhook", "critical",
                                   "Discord webhook in binary", m.group(0)[:100], rel, None, "")
            # vendor secret patterns in native code / dex strings
            if SECRET_HINT.search(s):
                for rx, sev, label, note in R.SECRET_PATTERNS_EXTRA:
                    for m in rx.finditer(s):
                        val = (m.group(1) if m.lastindex else m.group(0)) or m.group(0)
                        self.collector.add("secrets", label, sev,
                                           "%s (in binary)" % label, val[:160], rel, None, "", note)
            # vulnerable library version banners in native code
            if R.CVE_HINTS.search(s):
                for entry in R.CVE_DB:
                    for m in entry["find"].finditer(s):
                        ver = next((g for g in m.groups() if g), None)
                        if not ver:
                            continue
                        try:
                            bad = entry["bad"](ver)
                        except Exception:
                            bad = False
                        if not bad:
                            continue
                        key = "%s@%s" % (entry["lib"], ver)
                        if key not in self.cve_hits:
                            self.cve_hits[key] = {
                                "lib": entry["lib"], "version": ver, "cve": entry["cve"],
                                "sev": entry["sev"], "desc": entry["desc"], "fix": entry["fix"],
                                "evidence": [rel],
                            }
                        elif rel not in self.cve_hits[key]["evidence"] and len(self.cve_hits[key]["evidence"]) < 3:
                            self.cve_hits[key]["evidence"].append(rel)
            for m in RE_URL.finditer(s):
                self._add_endpoint(m.group(0).rstrip(".,;:)]}'\"\\\\"), rel, None,
                                   scheme=m.group(0).split(":")[0])
            for m in RE_IPV4.finditer(s):
                ip = m.group(0)
                parts = ip.split(".")
                if len(parts) == 4 and all(p.isdigit() and int(p) <= 255 for p in parts):
                    if not (ip.startswith("127.") or ip == "0.0.0.0") and not R.looks_like_version_ip(ip):
                        self._add_endpoint(ip, rel, None, ip=True)

    # ---------------- post-scan aggregation ----------------
    def _post_scan_findings(self):
        add = self.collector.add

        # cleartext endpoints aggregated
        clear = [e for e in self.endpoints.by_key.values() if e["scheme"] == "http"
                 and e["kind"] in ("backend", "unknown")]
        if clear:
            sample = ", ".join(sorted({e["host"] for e in clear})[:5])
            add("network", "Cleartext HTTP", "medium",
                "%d cleartext HTTP endpoint(s) referenced" % len(clear),
                sample, clear[0]["file"], clear[0]["line"], "",
                "Plain-HTTP endpoints can be intercepted/modified; prefer HTTPS everywhere.")

        # firebase / s3 aggregated
        fb = [e for e in self.endpoints.by_key.values() if e["host"].endswith(("firebaseio.com", "firebasedatabase.app"))]
        if fb:
            add("network", "Firebase database", "medium",
                "Firebase Realtime Database URL(s) embedded",
                ", ".join(sorted({e["host"] for e in fb})[:5]), fb[0]["file"], fb[0]["line"], "",
                "Firebase DBs are commonly left with open rules - verify security rules for this project.")
        s3 = [e for e in self.endpoints.by_key.values() if e["host"].endswith("amazonaws.com")
              and ("s3" in e["host"] or "s3" in e["value"].lower())]
        if s3:
            add("network", "S3 endpoint", "medium",
                "AWS S3 endpoint(s) referenced",
                ", ".join(sorted({e["host"] for e in s3})[:5]), s3[0]["file"], s3[0]["line"], "",
                "Buckets may be public - verify bucket policies.")

        # permission analysis -> findings + structure
        raw_perms = self.p.get("permissions") or []
        entries = []
        groups = {"dangerous": [], "special": [], "signature": [], "normal": [], "custom": []}
        perm_set = set(raw_perms)
        for name in raw_perms:
            info = PERMISSION_INFO.get(name)
            if info:
                group, note, points = info
            elif name.startswith("android.permission."):
                group, note, points = "normal", "", 0
            else:
                group, note, points = "custom", "Custom permission (app or SDK defined)", 0
            entry = {"name": name, "group": group, "note": note, "points": points}
            entries.append(entry)
            groups.setdefault(group, []).append(entry)

        flags = []
        sms = {"READ_SMS", "RECEIVE_SMS", "SEND_SMS"}
        contactish = {"READ_CONTACTS", "READ_CALL_LOG"}
        has_sms = bool(perm_set & {"android.permission." + x for x in sms})
        has_contact = bool(perm_set & {"android.permission." + x for x in contactish})
        if has_sms and has_contact:
            flags.append({"severity": "high", "title": "Surveillance-style permission combination",
                          "note": "SMS access combined with contacts/call-log access - the standard spyware dataset. Verify a legitimate purpose."})
        if "android.permission.SYSTEM_ALERT_WINDOW" in perm_set and (
                "android.permission.REQUEST_INSTALL_PACKAGES" in perm_set or has_sms):
            flags.append({"severity": "high", "title": "Overlay + install/SMS combination",
                          "note": "Overlay windows plus package-install or SMS ability is the classic fraud-app toolkit (fake login screens, silent installs)."})
        if "android.permission.RECORD_AUDIO" in perm_set and has_sms:
            flags.append({"severity": "medium", "title": "Microphone + SMS combination",
                          "note": "Covert audio capture plus SMS reading - possible spyware signal."})
        if "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_set or any(
                e["name"].startswith("android.permission.BIND_ACCESSIBILITY") for e in entries):
            flags.append({"severity": "high", "title": "Accessibility service declared",
                          "note": "Accessibility services can read the screen and click buttons - heavily abused by banking trojans to steal OTPs."})

        perm_points = min(20, sum(e["points"] for e in entries))
        for f in flags:
            add("permissions_risks", "Permission flag", f["severity"], f["title"],
                "", None, None, "", f["note"], norm="flag:" + f["title"])

        # cert risks -> findings
        cert = self.p.get("cert") or {}
        for r in cert.get("risks") or []:
            add("cert_risks", "Signing certificate", r[0], r[1],
                "", None, None, "", r[2], norm="cert:" + r[1])

        # trackers
        self.trackers = []
        for prefix, label, kind in TRACKER_PKGS:
            ev = [rp for rp in self.relpaths if rp.startswith(("jadx/sources/" + prefix,
                                                              "apktool/smali" + prefix.replace("/", "/")))][:5]
            if not ev:
                ev = [rp for rp in self.relpaths if ("/" + prefix + "/") in ("/" + rp)][:5]
            if ev:
                self.trackers.append({"package": prefix.replace("/", "."), "name": label,
                                      "kind": kind, "evidence": ev[:3]})

        self.perm_analysis = {
            "total": len(entries),
            "groups": {g: sorted(v, key=lambda e: -e["points"]) for g, v in groups.items()},
            "entries": entries,
            "flags": flags,
            "points": perm_points,
        }

        # ---- packers / tamper / frameworks (file signatures + content markers)
        joined_paths = "\n".join(rp.lower() for rp in self.relpaths)
        packers = []
        for fam in R.PACKERS:
            file_hits = []
            for sig in fam["files"]:
                sig_l = sig.lower()
                if sig_l in joined_paths:
                    file_hits += [rp for rp in self.relpaths if sig_l in rp.lower()][:3]
            ev = self.pkg_markers.get(fam["family"]) or file_hits
            if ev:
                packers.append({"family": fam["family"], "evidence": ev[:4]})
        self.packers_found = packers
        if packers:
            add("code_risks", "Packer / protector", "medium",
                "Commercial packer detected: %s" % ", ".join(p["family"] for p in packers),
                "", None, None, "",
                "A packer/protector encrypts or hides the real dex payload - static analysis sees "
                "only the loader. Treat source-level findings as INCOMPLETE for this app.")

        tamper = []
        for ts in R.TAMPER_SIGNATURES:
            file_hits = []
            for sig in ts["files"]:
                sig_l = sig.lower()
                if sig_l in joined_paths:
                    file_hits += [rp for rp in self.relpaths if sig_l in rp.lower()][:3]
            ev = self.tamper_markers.get(ts["name"]) or file_hits
            if ev:
                tamper.append({"name": ts["name"], "evidence": ev[:4]})
        self.tamper_found = tamper
        if tamper:
            add("code_risks", "Tampering / hooking", "high",
                "Patch/hook framework detected: %s" % ", ".join(t["name"] for t in tamper),
                "", None, None, "",
                "Signatures of APK patching/hooking frameworks are present - this build appears "
                "modified after the developer released it (SSL bypass, ad removal, injected hooks).")

        frameworks = []
        for fw in R.FRAMEWORKS:
            hit = any(sig.lower() in joined_paths for sig in fw["files"]) or any(
                pkg in joined_paths for pkg in fw["packages"])
            if hit:
                frameworks.append(fw["name"])
        self.frameworks_found = frameworks

        # ---- CVE list finalize (sorted by severity)
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.cve_list = sorted(self.cve_hits.values(),
                               key=lambda c: sev_rank.get(c["sev"], 9))
        self.stats["cve_hits"] = len(self.cve_list)
        for c in self.cve_list[:15]:
            add("code_risks", "Vulnerable library", c["sev"] if c["sev"] != "info" else "low",
                "%s %s - known-issue version (%s)" % (c["lib"], c["version"], c["cve"]),
                ", ".join(c["evidence"])[:200], None, None, "", c["desc"],
                norm="cve:%s@%s" % (c["lib"], c["version"]))

        # ---- emails stat
        self.stats["emails_found"] = len(self.emails)

        # ---- malware-family verdict
        endpoint_groups = self.endpoints.finalize()
        self.verdict = VERDICT.build_verdict(
            self.collector.items, self.perm_analysis, endpoint_groups, self.trackers,
            self.p.get("cert") or {}, self.packers_found, self.tamper_found, self.stats)

        # ---- behavior data-flow map (sources -> behaviors -> destinations)
        self._build_behavior_map(endpoint_groups)

    # ---------------- behavior map ----------------
    def _build_behavior_map(self, endpoint_groups):
        perm = getattr(self, "perm_analysis", {"entries": []})
        perm_names = {e["name"] for e in perm.get("entries", [])}
        label_of = {e["name"]: e["note"] or e["name"].replace("android.permission.", "")
                    for e in perm.get("entries", [])}

        def p(x):
            return "android.permission." + x in perm_names

        # sources (what the app can take)
        sources = []
        for short, perms in [
            ("SMS messages", ["READ_SMS", "RECEIVE_SMS"]),
            ("Contacts", ["READ_CONTACTS"]),
            ("Call history", ["READ_CALL_LOG"]),
            ("Microphone", ["RECORD_AUDIO"]),
            ("Camera", ["CAMERA"]),
            ("Precise location", ["ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"]),
        ]:
            if any(p(x) for x in perms):
                sources.append(short)

        # behaviors detected in code
        cats = {f["category"] for f in self.collector.items}
        behaviors = []
        for cat, label in [
            ("Device identifiers", "Device identifiers (IMEI/Android ID)"),
            ("Reads the clipboard", "Clipboard read"),
            ("Dynamic code loading (DexClassLoader)", "Dynamic code loading"),
            ("Executes OS commands", "OS command execution"),
        ]:
            if cat in cats and label:
                behaviors.append(label)

        # destinations (where data can go)
        dests = []
        by_kind = {g["kind"]: g for g in endpoint_groups}
        for kind in ("backend", "unknown"):
            for item in by_kind.get(kind, {}).get("items", [])[:6]:
                dests.append(item["host"])

        edges = []
        if sources and behaviors:
            edges.append({"from": "sources", "to": "behaviors", "label": "collect"})
        if behaviors and dests and p("INTERNET"):
            edges.append({"from": "behaviors", "to": "destinations", "label": "send over INTERNET"})
        elif sources and dests and p("INTERNET"):
            edges.append({"from": "sources", "to": "destinations", "label": "possible exfil"})

        note = ("Diagram is heuristic: left = sensitive data the app may access (from permissions), "
                "middle = collection behaviors found in code, right = network destinations found in code.")
        self.behavior_map = {
            "sources": sources, "behaviors": behaviors, "destinations": dests,
            "edges": edges, "note": note, "has_internet": p("INTERNET"),
        }

    # ---------------- exfiltration narrative ----------------
    def exfiltration(self):
        perm = getattr(self, "perm_analysis", {"entries": []})
        sources = [e["note"] or e["name"] for e in perm.get("entries", []) if e["points"] >= 3]
        dests = getattr(self, "_endpoints_final", None) or self.endpoints.finalize()
        trackers = getattr(self, "trackers", [])
        by_kind = {g["kind"]: g for g in dests}
        tracker_hosts = []
        for kind in ("analytics", "ads", "crash", "push"):
            g = by_kind.get(kind)
            if g:
                tracker_hosts += [i["host"] for i in g["items"][:6]]
        unknown = [i["host"] for i in by_kind.get("unknown", {}).get("items", [])[:10]]
        backend = [i["host"] for i in by_kind.get("backend", {}).get("items", [])[:10]]
        internet = "android.permission.INTERNET" in {e["name"] for e in perm.get("entries", [])}

        if not internet:
            note = "App does not declare android.permission.INTERNET - large-scale data exfiltration is unlikely."
        elif sources and unknown:
            note = ("This app can access sensitive data (%d capability/ies) AND talks to %d non-standard "
                    "endpoint(s) not belonging to a known provider. Cross-check what it collects against "
                    "its privacy policy." % (len(sources), len(unknown)))
        elif sources:
            note = ("App can access sensitive data (%d capability/ies) and communicates mainly with known "
                    "SDK/analytics hosts. Still verify disclosure." % len(sources))
        elif dests:
            note = "No high-risk data-source permissions found, but the app has network endpoints (SDK traffic)."
        else:
            note = "No significant network activity or sensitive permissions detected."

        return {
            "internet": internet,
            "data_sources": sources[:12],
            "tracker_hosts": sorted(set(tracker_hosts))[:12],
            "unknown_hosts": unknown,
            "backend_hosts": backend,
            "trackers_count": len(trackers),
            "note": note,
        }


# --------------------------------------------------------------------------
# scoring + report assembly
# --------------------------------------------------------------------------
def compute_score(findings, perm_points):
    group_scores = {}
    for f in findings:
        g = f["group"]
        group_scores[g] = group_scores.get(g, 0) + SEV_WEIGHT.get(f["severity"], 0)
    if perm_points:
        group_scores["permissions_risks"] = group_scores.get("permissions_risks", 0) + perm_points
    capped = {}
    for g, pts in group_scores.items():
        capped[g] = min(GROUP_CAPS.get(g, 10), pts)
    risk = min(100, sum(capped.values()))
    if risk < 20:
        grade = "A"
    elif risk < 35:
        grade = "B"
    elif risk < 50:
        grade = "C"
    elif risk < 65:
        grade = "D"
    elif risk < 80:
        grade = "E"
    else:
        grade = "F"
    drivers = sorted(
        [{"group": g, "label": GROUP_LABELS.get(g, g), "points": p,
          "share": round(100 * p / max(1, sum(capped.values())))} for g, p in capped.items()
         if p > 0],
        key=lambda d: -d["points"])
    return {"risk": risk, "grade": grade, "group_scores": capped, "drivers": drivers,
            "legend": "Risk score 0-100 (lower is better). Grade A = minimal risk, F = high risk."}


def analyze(pipeline, progress_cb=None):
    """Build the complete report dict from a decompiler pipeline result."""
    sc = Scanner(pipeline, progress_cb)
    findings, endpoints, stats = sc.run()
    sc._endpoints_final = endpoints

    meta = {
        "filename": pipeline.get("original_name"),
        "file_size": pipeline.get("apk_size"),
        "apk_sha256": pipeline.get("apk_sha256"),
        "package": pipeline.get("package"),
        "app_label": pipeline.get("app_label"),
        "version_name": pipeline.get("version_name"),
        "version_code": pipeline.get("version_code"),
        "min_sdk": pipeline.get("min_sdk"),
        "target_sdk": pipeline.get("target_sdk"),
        "launchable_activity": pipeline.get("launchable_activity"),
        "splits": pipeline.get("splits") or [],
        "frameworks": sc.frameworks_found,
        "scan_mode": pipeline.get("scan_mode", "deep"),
        "tool_versions": pipeline.get("tool_versions") or {},
        "duration_sec": round(time.time() - (pipeline.get("_t0") or time.time()), 1),
        "warnings": pipeline.get("warnings") or [],
        "logs": pipeline.get("logs") or {},
        "stats": stats,
    }

    score = compute_score(findings, sc.perm_analysis.get("points", 0))
    files_flagged = {}
    for f in findings:
        if f["file"]:
            files_flagged[f["file"]] = files_flagged.get(f["file"], 0) + f["count"]
    top_files = sorted(files_flagged.items(), key=lambda kv: -kv[1])[:8]

    return {
        "meta": meta,
        "score": score,
        "verdict": sc.verdict,
        "cve": sc.cve_list,
        "packers": sc.packers_found,
        "tamper": sc.tamper_found,
        "permissions": sc.perm_analysis,
        "cert": pipeline.get("cert") or {},
        "findings": findings[:RENDER_CAP],
        "findings_truncated": max(0, len(findings) - RENDER_CAP),
        "endpoints": {"groups": endpoints,
                      "summary_counts": {g["kind"]: sum(i["count"] for i in g["items"]) for g in endpoints}},
        "trackers": sc.trackers,
        "exfiltration": sc.exfiltration(),
        "manifest_intel": sc.manifest_intel,
        "behavior_map": sc.behavior_map,
        "emails": [{"email": k, "count": v} for k, v in
                   sorted(sc.emails.items(), key=lambda kv: -kv[1])[:60]],
        "files_most_flagged": [{"file": f, "count": c} for f, c in top_files],
    }
