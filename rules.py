"""
rules.py - static knowledge bases for the APK Security Analyzer.

Everything here is an offline, bundled list:
  * CVE_DB            known-vulnerable third-party library versions (version
                      banners are matched inside the APK; matching is
                      best-effort - a false negative is more likely than a
                      false positive, so "nothing found" != "safe")
  * SECRET_PATTERNS   vendor-specific credential formats (Stripe, Twilio,
                      GitHub, SendGrid, database connection strings, ...)
  * PACKERS           file/package signatures of commercial APK packers
  * TAMPER_SIGNATURES signatures of hooking/modding/patching frameworks
                      (Frida, Xposed, SandHook, Lucky Patcher, ...)
  * FRAMEWORKS        runtime framework fingerprints (Flutter, RN, Unity...)
  * false-positive filters for domains / IPs harvested from code

Pure Python, no network access. Update the lists over time by editing here.
"""
import re


# --------------------------------------------------------------------------
# version comparison helper
# --------------------------------------------------------------------------
def ver_cmp(a, b):
    """Compare dotted version strings. Returns -1/0/1."""
    pa, pb = [], []
    for part in a.split("."):
        pa.append(int(part) if part.isdigit() else int(re.sub(r"\D", "", part) or 0))
    for part in b.split("."):
        pb.append(int(part) if part.isdigit() else int(re.sub(r"\D", "", part) or 0))
    while len(pa) < len(pb):
        pa.append(0)
    while len(pb) < len(pa):
        pb.append(0)
    for x, y in zip(pa, pb):
        if x != y:
            return -1 if x < y else 1
    return 0


# --------------------------------------------------------------------------
# CVE / vulnerable library database
# fields: lib, find (regex with version capture group), bad(version)->bool,
#         cve, sev, desc, fix
# --------------------------------------------------------------------------
def _lt(bound):
    return lambda v: ver_cmp(v, bound) < 0


def _openssl_bad(v):
    return (v.startswith(("1.0.1", "1.0.0", "0.9.8"))
            or (v.startswith("1.0.2") and ver_cmp(v, "1.0.2u") < 0)
            or (v.startswith("1.1.0") and ver_cmp(v, "1.1.0l") < 0)
            or (v.startswith("1.1.1") and ver_cmp(v, "1.1.1k") < 0))


CVE_DB = [
    # --- Java / Kotlin libraries ---
    {"lib": "OkHttp", "find": re.compile(r'\bokhttp[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("4.9.1"), "cve": "CVE-2021-0341", "sev": "medium",
     "desc": "Older OkHttp hostname verification could accept a certificate for the wrong domain.",
     "fix": "Upgrade to OkHttp 4.9.1+ (latest 4.x)."},
    {"lib": "OkHttp 2.x (EOL)", "find": re.compile(r'\bcom\.squareup\.okhttp[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": lambda v: True, "cve": "EOL", "sev": "medium",
     "desc": "The discontinued com.squareup.okhttp 2.x artifact (not the maintained okhttp3 line).",
     "fix": "Migrate to com.squareup.okhttp3."},
    {"lib": "Okio", "find": re.compile(r'\bokio[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("1.17.6"), "cve": "CVE-2023-3635", "sev": "low",
     "desc": "Older Okio GzipSource can throw unchecked exceptions on crafted gzip data (DoS).",
     "fix": "Upgrade Okio to 1.17.6+ / 3.4+."},
    {"lib": "Glide", "find": re.compile(r'\bglide[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("4.9.0"), "cve": "CVE-2020-5260", "sev": "medium",
     "desc": "Older Glide versions have local file disclosure issues via crafted drawable payloads.",
     "fix": "Upgrade to Glide 4.9.0+."},
    {"lib": "Fresco", "find": re.compile(r'\bfresco[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("2.0.0"), "cve": "CVE-2018-14498 (class)", "sev": "medium",
     "desc": "Fresco before 2.0.0 has known issues loading local file:// content in some configurations.",
     "fix": "Upgrade to Fresco 2.x or newer."},
    {"lib": "Retrofit (EOL)", "find": re.compile(r'\bretrofit[/-]1\.(?:\d+\.\d+|9\.0)\b', re.I),
     "bad": lambda v: True, "cve": "EOL", "sev": "low",
     "desc": "Retrofit 1.x is long unsupported.",
     "fix": "Upgrade to Retrofit 2.x."},
    {"lib": "Jackson-databind", "find": re.compile(r'\bjackson-databind[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("2.9.10.8"), "cve": "CVE-2020-8840 (class)", "sev": "high",
     "desc": "Older Jackson-databind releases have a long history of unsafe deserialization (RCE-class) CVEs.",
     "fix": "Upgrade to the latest Jackson-databind 2.x."},
    {"lib": "Fastjson", "find": re.compile(r'\bfastjson[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("1.2.83"), "cve": "CVE-2022-25845", "sev": "critical",
     "desc": "Fastjson autoType deserialization bypass (remote code execution).",
     "fix": "Upgrade Fastjson to 1.2.83+ or replace with Jackson/Gson."},
    {"lib": "SnakeYAML", "find": re.compile(r'\bsnakeyaml[/-](\d+\.\d+)\b', re.I),
     "bad": _lt("2.0"), "cve": "CVE-2022-1471", "sev": "high",
     "desc": "SnakeYAML Constructor allows arbitrary code execution from untrusted YAML.",
     "fix": "Upgrade SnakeYAML 2.0+ or parse with SafeConstructor."},
    {"lib": "Guava", "find": re.compile(r'\bguava[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("32.0.0"), "cve": "CVE-2023-2976", "sev": "medium",
     "desc": "Guava FileBackedOutputStream temp files created with weak permissions on Android.",
     "fix": "Upgrade Guava to 32.0.0+ (android flavor)."},
    {"lib": "Apache Commons Text", "find": re.compile(r'\bcommons-text[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("1.10.0"), "cve": "CVE-2022-42889", "sev": "critical",
     "desc": "StringSubstitution interpolation RCE (Text4Shell).",
     "fix": "Upgrade commons-text to 1.10.0+."},
    {"lib": "Log4j", "find": re.compile(r'\blog4j-core[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("2.17.0"), "cve": "CVE-2021-44228", "sev": "critical",
     "desc": "Log4Shell JNDI injection (rare on Android but check embedded JVM code).",
     "fix": "Upgrade log4j-core to 2.17+."},
    {"lib": "Netty", "find": re.compile(r'\bnetty-(?:all|common|handler)?[/-](\d+\.\d+\.\d+)\.?Final\b', re.I),
     "bad": _lt("4.1.71"), "cve": "CVE-2021-43797 (class)", "sev": "medium",
     "desc": "Older Netty releases carry several request-smuggling / info-leak CVEs.",
     "fix": "Upgrade Netty to 4.1.71+."},
    {"lib": "Apache HttpClient", "find": re.compile(r'\bhttpclient[/-](\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": _lt("4.5.13"), "cve": "CVE-2020-13956", "sev": "low",
     "desc": "HttpClient may misinterpret the URI authority component.",
     "fix": "Upgrade httpclient to 4.5.13+."},
    {"lib": "Bouncy Castle", "find": re.compile(r'\bbcprov(?:-jdk15on|-[a-z0-9]+)?[/-](\d+\.\d+)\b', re.I),
     "bad": _lt("1.51"), "cve": "CVE-2015-7940 (class)", "sev": "medium",
     "desc": "Very old Bouncy Castle releases have weak/incorrect curve validation.",
     "fix": "Upgrade bcprov to a current 1.7x release."},
    {"lib": "Tink", "find": re.compile(r'\btink[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "1.2.0") >= 0 and ver_cmp(v, "1.5.1") < 0,
     "cve": "CVE-2020-8928", "sev": "medium",
     "desc": "Tink 1.2.0-1.5.0 Ed25519 signature malleability.",
     "fix": "Upgrade Tink to 1.5.1+."},
    {"lib": "Play Core", "find": re.compile(r'\bplay[/-]?core[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("1.10.3"), "cve": "CVE-2021-39665 (advisory)", "sev": "medium",
     "desc": "Pre-2021 Play Core library versions have known local file-exposure issues (Google Aug-2021 advisory).",
     "fix": "Update the Play Core dependency to the latest release."},
    {"lib": "Cordova-android", "find": re.compile(r'\bcordova[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": _lt("9.0.0"), "cve": "CVE-2019-10799 (class)", "sev": "high",
     "desc": "Older Cordova-android has WebView same-origin / file:// access bypass issues.",
     "fix": "Upgrade cordova-android to 9.0.0+ and review allow-navigation whitelist."},
    # --- native libraries (version banners inside .so) ---
    {"lib": "OpenSSL", "find": re.compile(r'\bOpenSSL\s+(\d+\.\d+\.\d+[a-z]*)\b', re.I),
     "bad": _openssl_bad, "cve": "CVE-2014-0160 / CVE-2021-3449 (family)", "sev": "high",
     "desc": "Embedded OpenSSL version has known vulnerabilities (Heartbleed-era 1.0.1x or pre-1.1.1k).",
     "fix": "Rebuild bundled native code against a current OpenSSL/BoringSSL."},
    {"lib": "zlib", "find": re.compile(r'\bzlib\s+version\s+(\d+\.\d+\.\d+)|\bdeflate\s+(\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "1.2.11") < 0, "cve": "CVE-2016-9843 (class)", "sev": "medium",
     "desc": "zlib before 1.2.11 has crafted-input memory issues.",
     "fix": "Rebuild native code with zlib 1.2.11+."},
    {"lib": "libpng", "find": re.compile(r'\blibpng\s+version\s+(\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "1.6.35") < 0, "cve": "CVE-2018-13785", "sev": "medium",
     "desc": "libpng before 1.6.35 png_check_fp_number out-of-bounds read.",
     "fix": "Rebuild with libpng 1.6.35+."},
    {"lib": "Expat", "find": re.compile(r'\bexpat[_\s]?(\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "2.4.4") < 0, "cve": "CVE-2022-43680", "sev": "high",
     "desc": "Expat before 2.4.4 use-after-free in XML parsing.",
     "fix": "Rebuild with expat 2.4.4+."},
    {"lib": "SQLite", "find": re.compile(r'\b(?:SQLite|sqlite3)\s+(\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "3.31.0") < 0, "cve": "CVE-2019-16168 (class)", "sev": "medium",
     "desc": "Older SQLite builds carry known fts / corrupt-database CVEs.",
     "fix": "Rebuild with SQLite 3.31+ or use the OS-provided library."},
    {"lib": "libcurl", "find": re.compile(r'\blibcurl[/-](\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "7.86.0") < 0, "cve": "CVE-2022-42916 (class)", "sev": "medium",
     "desc": "Older curl has HSTS/proxy-reuse and many parsing CVEs.",
     "fix": "Rebuild with curl 7.86+."},
    {"lib": "libxml2", "find": re.compile(r'\blibxml[2]?\s+(?:version\s+)?(\d+\.\d+\.\d+)\b', re.I),
     "bad": lambda v: ver_cmp(v, "2.9.10") < 0, "cve": "CVE-2019-20388 (class)", "sev": "medium",
     "desc": "Older libxml2 has use-after-free parsing issues.",
     "fix": "Rebuild with libxml2 2.9.10+."},
    {"lib": "FreeType", "find": re.compile(r'\bFreeType\s+(\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": lambda v: ver_cmp(v, "2.10.4") < 0, "cve": "CVE-2020-15999", "sev": "high",
     "desc": "FreeType before 2.10.4 heap buffer overflow in glyph handling (exploited in the wild).",
     "fix": "Rebuild with FreeType 2.10.4+."},
    {"lib": "FFmpeg", "find": re.compile(r'\bFFmpeg\s+(?:version\s+)?(?:n)?(\d+\.\d+(?:\.\d+)?)\b', re.I),
     "bad": lambda v: ver_cmp(v, "4.4") < 0, "cve": "advisory", "sev": "info",
     "desc": "Old FFmpeg builds have many known media-parsing CVEs.",
     "fix": "Rebuild with a current FFmpeg release."},
]

# Fast pre-filter: run CVE regexes only on lines/strings that mention one of
# these tokens (case-insensitive) - keeps full-scan cost acceptable on phones.
CVE_HINTS = re.compile(
    r"okhttp|okio|glide|fresco|retrofit|jackson|fastjson|snakeyaml|guava|commons-text|"
    r"log4j|netty|httpclient|bcprov|bouncycastle|tink|play.?core|cordova|"
    r"openssl|zlib|deflate|libpng|expat|sqlite|libcurl|libxml|freetype|ffmpeg", re.I)


# --------------------------------------------------------------------------
# extra vendor secret patterns  (regex, severity, category label, note)
# --------------------------------------------------------------------------
SECRET_PATTERNS_EXTRA = [
    (re.compile(r'\bsk_live_[0-9A-Za-z]{10,99}\b'), "critical", "Stripe LIVE secret key",
     "A live Stripe secret key ships in this APK - anyone can charge cards with it. Revoke now."),
    (re.compile(r'\brk_live_[0-9A-Za-z]{10,99}\b'), "critical", "Stripe restricted LIVE key",
     "A live restricted Stripe key ships in this APK. Revoke now."),
    (re.compile(r'\bsk_test_[0-9A-Za-z]{10,99}\b'), "medium", "Stripe test key",
     "Stripe test key embedded - verify no test credentials are left in release builds."),
    (re.compile(r'\bgh[pousr]_[0-9A-Za-z]{30,255}\b'), "critical", "GitHub access token",
     "A GitHub token ships in the APK - repository access can be abused. Revoke and rotate."),
    (re.compile(r'\bglpat-[0-9A-Za-z_\-]{20,40}\b'), "critical", "GitLab personal access token",
     "GitLab PAT embedded in the APK. Revoke and rotate."),
    (re.compile(r'\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\b'), "high", "SendGrid API key",
     "SendGrid key embedded - can be used for spam/phishing from your identity. Revoke."),
    (re.compile(r'\bSK[0-9a-fA-F]{32}\b'), "high", "Twilio API key",
     "Twilio API key format detected - verify and rotate if real."),
    (re.compile(r'\bsq0atp-[0-9A-Za-z_\-]{20,60}\b'), "critical", "Square access token",
     "Square access token embedded. Revoke now."),
    (re.compile(r'\bsq0csp-[0-9A-Za-z_\-]{20,60}\b'), "high", "Square OAuth client secret",
     "Square client secret embedded."),
    (re.compile(r'\bEA[A-Za-z0-9]{100,}\b'), "high", "Facebook/Meta access token",
     "Facebook access token format detected - can read owned pages/ad accounts."),
    (re.compile(r'\b(?:ya29\.[0-9A-Za-z_\-]{20,})\b'), "high", "Google OAuth access token",
     "Short-lived Google OAuth token embedded - tokens in code indicate broken auth flow."),
    (re.compile(r'\b\d{12}-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b'), "low",
     "Google OAuth client ID", "OAuth client IDs are public by design - verify no matching secret ships too."),
    (re.compile(r'\bmongodb(?:\+srv)?://[^\s"\'<>]{6,300}'), "critical", "MongoDB connection string",
     "A full database connection string (may include user:password) is embedded."),
    (re.compile(r'\bpostgres(?:ql)?://[^\s"\'<>]{6,300}'), "critical", "PostgreSQL connection string",
     "A full database connection string (may include user:password) is embedded."),
    (re.compile(r'\bmysql://[^\s"\'<>]{6,300}'), "critical", "MySQL connection string",
     "A full database connection string (may include user:password) is embedded."),
    (re.compile(r'\bredis://[^\s"\'<>@]{3,120}@[^\s"\'<>]{3,120}'), "high", "Redis URL with password",
     "Redis URL containing credentials."),
    (re.compile(r'\bftp://[^\s:/\'"<>@]{2,64}:[^\s@\'"<>]{4,128}@[^\s"\'<>]{4,200}'), "high",
     "FTP URL with credentials", "Plaintext FTP credentials embedded."),
    (re.compile(r'["\']?(?:Authorization|authorization)["\']?\s*[:=,]\s*["\']?Bearer\s+[A-Za-z0-9._\-]{16,}'),
     "high", "Hardcoded Bearer token", "A Bearer token is baked into request code - it will not refresh and leaks to anyone."),
    (re.compile(r'["\']?(?:api[_-]?key|apikey)["\']?\s*[:=,]\s*["\']([A-Za-z0-9_\-\.]{16,64})["\']', re.I),
     "medium", "Hardcoded API-key assignment", "Key-shaped assignment in code - verify it is not a real secret."),
    (re.compile(r'\b(?:secret|password|passwd|pwd)\s*[:=]\s*["\']([^"\'\s]{6,100})["\']', re.I),
     "medium", "Hardcoded credential-looking assignment",
     "Hardcoded password/secret-shaped string - verify and remove."),
]

RE_EMAIL = re.compile(
    r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b')
EMAIL_NOISE = ("example.com", "example.org", "schemas.android.com", "localhost",
               "w3.org", "android.com", "users.noreply.github.com", "your@email",
               "email@example", "test@test", "user@host", "@2x", "png", "jpeg",
               "img@", "image@", "domain.com", "company.com", "fonts@android")


# --------------------------------------------------------------------------
# commercial packers / protectors
# file_signatures: substrings matched against decompiled file paths
# package_hints:   substrings matched against smali/java source content
# --------------------------------------------------------------------------
PACKERS = [
    {"family": "360 Jiagu (Qihoo 360)", "files": ["libjiagu.so", "libjiagu_x86.so", "libjiagu_art.so", "libjiagu_a.so"],
     "packages": ["com/qihoo/util", "com/qihoo/360replugin", "com/stub/StubApp"]},
    {"family": "Bangcle / SecNeo", "files": ["libDexHelper.so", "libSecShell.so", "libsecexe.so", "classes0.dex"],
     "packages": ["com/wrapper/proxyapplication"]},
    {"family": "Ijiami", "files": ["libexec.so", "libexecmain.so", "ijiami.dat", "ajm.db"],
     "packages": ["com/ijiami/", "com/nsafer/"]},
    {"family": "Tencent Legu / legu", "files": ["libshella.so", "libshellx.so", "libtup.so", "mix.dex"],
     "packages": []},
    {"family": "Alibaba Mobisec", "files": ["libmobisec.so", "libsgmainso-6.4", "libsgsecuritybodyso"],
     "packages": ["com/alibaba/wireless/security"]},
    {"family": "Baidu protect", "files": ["libbaiduprotect.so", "libbaiduprotect_x86.so"],
     "packages": ["com/baidu/protect"]},
    {"family": "NQ Shield", "files": ["libnesec.so", "libNSaferOnly.so"],
     "packages": []},
    {"family": "APKProtect", "files": ["libappprotect.so", "libprotect_class.so"],
     "packages": []},
    {"family": "DexProtector", "files": [],
     "packages": ["licensing/dexprotector", "com/licel/"]},
    {"family": "AppGuard (INKA)", "files": ["libAppGuard.so", "libNGP-mobile.so"],
     "packages": []},
    {"family": "KaiXin / KWS", "files": ["libkwscmm.so", "libkwssgmain.so", "libkwssgsec.so"],
     "packages": []},
    {"family": "Alicare / IpGuard", "files": ["libipguard.so", "libcare.so"],
     "packages": ["com/ipguard/"]},
    {"family": "Generic wrapper (packed dex in assets)", "files": ["assets/classes.dex", "assets/inject.dex"],
     "packages": []},
]


# --------------------------------------------------------------------------
# tamper / hooking / modding framework signatures (patch detection)
# --------------------------------------------------------------------------
TAMPER_SIGNATURES = [
    {"name": "Frida instrumentation gadget", "files": ["libfrida-gadget.so", "libfrida-agent.so", "frida-gadget"],
     "packages": ["re/frida/server", "frida/injector"], "strings": ["gum-js-loop", "frida:gum"]},
    {"name": "Xposed framework hooks", "files": [], "packages": ["de/robv/android/xposed", "xposedbridge"],
     "strings": ["XposedBridge", "de.robv.android.xposed"]},
    {"name": "LSPosed / EdXposed", "files": [], "packages": ["org/meowcat/edxposed", "io/github/lsposed"],
     "strings": ["LSPosed", "EdXposed"]},
    {"name": "SandHook", "files": ["libsandhook.so"], "packages": ["com/swift/sandhook"], "strings": ["SandHook"]},
    {"name": "Epic (Dexposed port)", "files": ["libepic.so"], "packages": ["com/tiann/epic"], "strings": ["epic.hook"]},
    {"name": "VirtualApp / VirtualXposed container", "files": [], "packages": ["com/lody/virtual", "io/virtualapp"],
     "strings": ["VirtualXposed"]},
    {"name": "Lucky Patcher tampering", "files": [], "packages": [], "strings": ["LuckyPatcher", "chelpus"]},
    {"name": "MT Manager / NP Manager repack marker", "files": [], "packages": [], "strings": ["MTManager", "NPManager"]},
    {"name": "ApkPatcher (TechnoIndian) patch marker", "files": [], "packages": [], "strings": ["ApkPatcher", "TechnoIndian"]},
    {"name": "Smali SSL-unpinning patch", "files": [], "packages": [], "strings": ["ssl_context_patch", "unpinning"]},
]


# --------------------------------------------------------------------------
# runtime framework fingerprints (checked against decompiled paths)
# --------------------------------------------------------------------------
FRAMEWORKS = [
    {"name": "Flutter", "files": ["libflutter.so", "libapp.so"], "packages": ["io/flutter"]},
    {"name": "React Native", "files": ["libhermes.so", "libjsc.so", "index.android.bundle"],
     "packages": ["com/facebook/react"]},
    {"name": "Jetpack Compose", "files": [], "packages": ["androidx/compose"]},
    {"name": "Unity", "files": ["libunity.so", "libil2cpp.so", "libmono.so"],
     "packages": ["com/unity3d"]},
    {"name": "Unreal Engine", "files": ["libUE4.so"], "packages": []},
    {"name": "Apache Cordova", "files": ["cordova.js"], "packages": ["org/apache/cordova"]},
    {"name": "Xamarin / Mono", "files": ["libmonodroid.so", "assemblies/"], "packages": []},
    {"name": "Tauri Mobile", "files": ["libtauri.so"], "packages": []},
]


# --------------------------------------------------------------------------
# false-positive filters
# --------------------------------------------------------------------------
# Reversed package-name prefixes that are almost always Java/Kotlin class
# names, not domains (com.example.app.MainActivity). Applied ONLY when the
# host did not match a known provider.
PKG_PREFIX = re.compile(
    r"^(?:android|androidx|java|javax|kotlin|kotlinx|rx|dagger|butterknife|"
    r"android\.support|com\.android|com\.google|com\.facebook|com\.squareup|"
    r"com\.bumptech|com\.jakewharton|com\.github|com\.example|com\.test|"
    r"org\.apache|org\.json|org\.junit|org\.jetbrains|org\.w3c|org\.xml|"
    r"io\.reactivex|io\.flutter|io\.grpc|com\.mycompany|com\.yourcompany|"
    r"javax\.microedition|chq|java\.util|java\.io|java\.net|java\.lang)\.")

R_DOT_RESOURCE = re.compile(r"^r\.(?:id|string|layout|drawable|dimen|style|color|menu|raw|anim|bool|integer|array)$", re.I)

# OID / version-like "IPs" (0.4.0.127, 1.3.6.1, 2.5.4.3 ...)
def looks_like_version_ip(ip):
    parts = ip.split(".")
    try:
        octs = [int(p) for p in parts]
    except ValueError:
        return True
    if len(octs) != 4:
        return True
    if octs[0] == 0:  # 0.x.y.z - version strings, not routable
        return True
    if all(o <= 9 for o in octs):  # OID-ish
        return True
    if octs[0] == 1 and octs[1] == 3 and octs[2] == 6:
        return True
    return False


def is_fp_domain(host):
    """True when a harvested 'domain' is really a class/package name."""
    h = host.lower()
    if R_DOT_RESOURCE.match(h):
        return True
    if h.count(".") < 1:
        return True
    if PKG_PREFIX.match(h):
        return True
    return False
