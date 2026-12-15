"""
verdict.py - offline malware-family verdict engine.

Takes the aggregated signals collected by scanner.Scanner (findings, permissions,
endpoints, trackers, certificate, packers, tamper markers) and produces a
weighted classification: which malware family the app behaves most like, with
signal-level evidence and a confidence estimate.

This is heuristic (like a weak AV engine), NOT a substitute for dynamic
analysis. Families and weights are intentionally conservative: an app only
gets a malicious verdict when MULTIPLE independent signals align.
"""

# Each family: list of (weight, rule_id, human description).
# rule(fn) receives a Ctx object with pre-built signal sets and returns True/False.
FAMILIES = [
    {
        "id": "sms_otp_stealer",
        "label": "SMS / OTP Stealer",
        "desc": "App appears built to harvest SMS (OTP codes) and forward them to attacker infrastructure.",
        "rules": [
            (6, lambda c: c.has_sms and c.exfil_channel,
             "SMS access combined with an embedded exfiltration channel (Telegram bot token / Discord webhook / bot API URL)"),
            (4, lambda c: c.has_sms and c.has_unknown_endpoints >= 3 and c.has_internet,
             "SMS access plus multiple unknown non-standard endpoints"),
            (3, lambda c: c.has_sms and c.has_accessibility,
             "SMS access plus an accessibility service (can read OTP codes off the screen)"),
            (2, lambda c: c.has_sms and c.has_internet and "sms" in c.code_cats and c.has_contacts,
             "SMS + contacts + SMS-related code patterns"),
        ],
    },
    {
        "id": "banking_trojan",
        "label": "Banking Trojan",
        "desc": "Capabilities match Android banking trojans: overlay attacks + OTP interception.",
        "rules": [
            (5, lambda c: c.has_accessibility and c.has_overlay and c.has_sms,
             "Accessibility + overlay + SMS - the classic banking-trojan toolkit"),
            (4, lambda c: c.has_accessibility and c.has_unknown_endpoints >= 3,
             "Accessibility service reporting to unknown endpoints"),
            (3, lambda c: c.has_accessibility and c.has_contacts,
             "Accessibility service plus contact harvesting"),
            (2, lambda c: c.has_overlay and c.has_sms and c.has_internet,
             "Overlay windows plus SMS reading (fake login overlays)"),
        ],
    },
    {
        "id": "spyware_stalkerware",
        "label": "Spyware / Stalkerware",
        "desc": "Comprehensive surveillance dataset: location, mic, camera, SMS, contacts.",
        "rules": [
            (5, lambda c: c.has_sms and c.has_contacts and c.has_location,
             "SMS + contacts + location - the standard surveillance dataset"),
            (4, lambda c: c.has_sms and c.has_mic,
             "SMS + microphone access (covert audio capture)"),
            (3, lambda c: c.has_bg_location and c.has_internet and (c.has_camera or c.has_mic),
             "Background location + media capture"),
            (2, lambda c: c.has_contacts and c.has_calllog and c.has_location,
             "Contacts + call log + location harvesting"),
            (2, lambda c: c.has_readlogs and (c.has_sms or c.has_contacts),
             "System log reading plus sensitive data access"),
        ],
    },
    {
        "id": "dropper_loader",
        "label": "Dropper / Loader",
        "desc": "App looks designed to download and execute additional payloads.",
        "rules": [
            (5, lambda c: c.has_dynload and c.has_install_pkgs,
             "Dynamic code loading plus permission to install other APKs"),
            (3, lambda c: c.has_dynload and c.has_exec,
             "Dynamic code loading plus OS command execution"),
            (2, lambda c: c.has_dynload and c.has_unknown_endpoints >= 2,
             "Dynamic code loading plus unknown download endpoints"),
        ],
    },
    {
        "id": "scam_fraud",
        "label": "Scam / Fraud",
        "desc": "Patterns typical of fake/fraud apps: premium SMS, overlay trickery, unsigned builds.",
        "rules": [
            (4, lambda c: c.has_send_sms and c.has_install_pkgs,
             "Silent SMS sending plus package-install ability"),
            (3, lambda c: c.has_send_sms and c.has_overlay,
             "SMS sending plus overlay windows (subscription-fraud pattern)"),
            (2, lambda c: c.has_overlay and c.has_ads >= 3,
             "Overlay windows plus heavy ad SDKs"),
            (2, lambda c: c.has_debug_cert and c.has_internet and c.has_sensitive_perms,
             "Debug-signed build with sensitive permissions (unofficial repack)"),
        ],
    },
    {
        "id": "adware",
        "label": "Adware",
        "desc": "Aggressive monetization: many ad networks + profiling + persistence.",
        "rules": [
            (4, lambda c: c.has_ads >= 4,
             "%d distinct ad-network SDKs embedded" % 4),
            (3, lambda c: c.has_ads >= 2 and c.has_overlay,
             "Ad SDKs plus overlay windows (out-of-app ad abuse)"),
            (2, lambda c: c.has_ads >= 2 and c.has_query_all,
             "Ad SDKs plus visibility into every installed app (profiling)"),
        ],
    },
    {
        "id": "ransomware_signal",
        "label": "Ransomware signal",
        "desc": "Device-admin + crypto primitives - screen-lock/encrypt abuse pattern.",
        "rules": [
            (5, lambda c: c.has_device_admin and c.has_aes_keys,
             "Device-admin rights plus hardcoded AES key material"),
            (3, lambda c: c.has_device_admin and c.has_exec,
             "Device-admin rights plus shell execution"),
        ],
    },
    {
        "id": "repackaged_modded",
        "label": "Repackaged / Modded",
        "desc": "Build artifacts indicate the original APK was unpacked, patched and re-signed.",
        "rules": [
            (6, lambda c: c.tamper_names,
             "Hook/patch framework signatures found"),
            (3, lambda c: c.has_debug_cert and c.cert_ok,
             "Signed with the public Android debug certificate"),
            (2, lambda c: c.has_packers,
             "Commercial packer/protector detected"),
            (1, lambda c: c.v1_only,
             "Only v1 (JAR) signature present - easy to modify"),
        ],
    },
]


class _Ctx:
    def __init__(self, findings, perm_analysis, endpoints, trackers, cert,
                 packers, tamper, stats):
        names = {e["name"] for e in perm_analysis.get("entries", [])}
        self.perm_set = names
        def has(p):
            return ("android.permission." + p) in names
        self.has_sms = has("READ_SMS") or has("RECEIVE_SMS") or has("SEND_SMS")
        self.has_send_sms = has("SEND_SMS")
        self.has_contacts = has("READ_CONTACTS")
        self.has_calllog = has("READ_CALL_LOG")
        self.has_location = has("ACCESS_FINE_LOCATION") or has("ACCESS_COARSE_LOCATION")
        self.has_bg_location = has("ACCESS_BACKGROUND_LOCATION")
        self.has_mic = has("RECORD_AUDIO")
        self.has_camera = has("CAMERA")
        self.has_readlogs = has("READ_LOGS")
        self.has_accessibility = bool(perm_analysis.get("flags")) and any(
            "Accessibility" in f["title"] for f in perm_analysis.get("flags", []))
        self.has_accessibility = self.has_accessibility or has("BIND_ACCESSIBILITY_SERVICE")
        self.has_overlay = has("SYSTEM_ALERT_WINDOW")
        self.has_device_admin = has("BIND_DEVICE_ADMIN")
        self.has_install_pkgs = has("REQUEST_INSTALL_PACKAGES") or has("INSTALL_PACKAGES")
        self.has_query_all = has("QUERY_ALL_PACKAGES")
        self.has_internet = has("INTERNET")
        sensitive = ["READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "READ_CALL_LOG",
                     "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
                     "RECORD_AUDIO", "CAMERA"]
        self.has_sensitive_perms = any(has(p) for p in sensitive)

        cats = {}
        for f in findings:
            cats.setdefault(f["category"], 0)
            cats[f["category"]] += f.get("count", 1)
        self.code_cats = {k.lower() for k in cats}
        self.has_dynload = any("Dynamic" in k for k in cats)
        self.has_exec = any("Executes OS commands" in k for k in cats)
        self.has_aes_keys = any("SecretKeySpec" in k or "AES" in k for k in cats)

        # exfil channels: telegram bot token / discord webhook / telegram API urls
        exfil_cats = ("Telegram bot token", "Discord webhook")
        self.exfil_channel = any(c in cats for c in exfil_cats)

        kind_counts = {g["kind"]: g for g in endpoints}
        unknown = kind_counts.get("unknown", {}).get("items", [])
        self.has_unknown_endpoints = len(unknown)
        ads = kind_counts.get("ads", {}).get("items", [])
        self.has_ads = len({i.get("host", "") for i in ads})

        cert_status = cert.get("status")
        self.has_debug_cert = bool(cert.get("risks")) and any(
            "debug" in r[1].lower() for r in cert.get("risks", []))
        self.cert_ok = cert_status == "ok"
        schemes = cert.get("schemes") or {}
        self.v1_only = cert_status == "ok" and not schemes.get("v2") and not schemes.get("v3")

        self.has_packers = bool(packers)
        self.tamper_names = [t["name"] for t in (tamper or [])]


def build_verdict(findings, perm_analysis, endpoints, trackers, cert,
                  packers, tamper, stats):
    ctx = _Ctx(findings, perm_analysis, endpoints, trackers, cert, packers, tamper, stats)

    scored = []
    for fam in FAMILIES:
        points = 0
        signals = []
        for weight, rule, desc in fam["rules"]:
            try:
                hit = rule(ctx)
            except Exception:
                hit = False
            if hit:
                points += weight
                signals.append(desc)
        if fam["id"] == "repackaged_modded" and ctx.tamper_names and signals:
            signals[0] = "Hook/patch framework signatures found: %s" % ", ".join(ctx.tamper_names[:4])
        if points >= 4:
            scored.append({"family": fam["label"], "id": fam["id"], "points": points,
                           "signals": signals})

    scored.sort(key=lambda s: -s["points"])

    if not scored:
        if ctx.has_sensitive_perms:
            verdict = {
                "family": "Legit / Utility (sensitive)",
                "confidence": 55,
                "fraud_likelihood": 25,
                "note": ("No strong malicious-signal combination, but the app accesses sensitive "
                         "data. Common for genuine banking/utility apps - verify the publisher."),
                "signals": ["Sensitive permissions present without a matching malicious pattern"],
            }
        else:
            verdict = {
                "family": "Legit / Utility",
                "confidence": 80,
                "fraud_likelihood": 5,
                "note": ("No malicious-signal combination detected. Heuristic verdict - "
                         "static analysis cannot prove absence of threats."),
                "signals": [],
            }
        verdict["top_matches"] = []
        verdict["disclaimer"] = "Heuristic offline classification - not a substitute for dynamic analysis."
        return verdict

    top = scored[0]
    confidence = min(92, 38 + top["points"] * 9)
    fraud = min(97, 30 + top["points"] * 11)
    verdict = {
        "family": top["family"],
        "confidence": confidence,
        "fraud_likelihood": fraud,
        "note": next(f["desc"] for f in FAMILIES if f["id"] == top["id"]),
        "signals": top["signals"][:6],
        "top_matches": scored[:3],
        "disclaimer": "Heuristic offline classification - not a substitute for dynamic analysis.",
    }
    return verdict
