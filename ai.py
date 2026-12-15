"""
ai.py - optional Gemini-powered analysis layer.

Design rules (security first):
  * The API key is read from the GEMINI_API_KEY environment variable ONLY.
    It is never hardcoded, never written to disk, never logged.
  * AI is additive and opt-in: with no key set, every feature of the analyzer
    still works 100% offline; the AI panel simply reports itself unavailable.
  * Responses are cached on disk (prompt-hash keyed) to conserve API quota.

Only the Python standard library is used for HTTP (no requests dependency).
"""
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from pathlib import Path

API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

DEFAULT_MODEL_CHAIN = [
    os.environ.get("AI_MODEL") or "gemini-2.5-flash",
    "gemini-2.5-flash",
    "gemini-flash-latest",
    "gemini-2.0-flash",
]

MAX_CONTEXT_CHARS = 14000
MAX_SNIPPET_CHARS = 8000


class AIError(Exception):
    pass


def api_key():
    k = os.environ.get("GEMINI_API_KEY", "").strip()
    return k or None


def enabled():
    """AI is available only when a key is configured (and not disabled)."""
    return bool(api_key()) and os.environ.get("AI_FEATURES", "1") != "0"


def cache_dir():
    d = Path(os.environ.get("DATA_DIR", "/tmp/apk-analyzer")) / "ai_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _cache_get(key):
    p = cache_dir() / ("%s.json" % key)
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def _cache_put(key, value):
    try:
        (cache_dir() / ("%s.json" % key)).write_text(
            json.dumps(value, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


# --------------------------------------------------------------------------
# low-level call with model fallback
# --------------------------------------------------------------------------
def _post_generate(model, prompt, timeout):
    url = "%s/%s:generateContent" % (API_BASE, model)
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"temperature": 0.4, "maxOutputTokens": 2048},
    }).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json",
        "X-goog-api-key": api_key() or "",
    })
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "replace"))
    text = (data.get("candidates") or [{}])[0].get("content", {}).get("parts", [{}])[0].get("text")
    if not text:
        raise AIError("Empty response from %s" % model)
    return text


def generate(prompt, timeout=120):
    """Call Gemini with a model fallback chain. Returns dict(ok, text, model)."""
    if not enabled():
        return {"ok": False, "error": "AI disabled: set GEMINI_API_KEY to enable (the analyzer works fully offline without it)."}
    last = "AI unavailable"
    chain = DEFAULT_MODEL_CHAIN
    seen = set()
    for model in chain:
        if model in seen:
            continue
        seen.add(model)
        try:
            text = _post_generate(model, prompt, timeout)
            return {"ok": True, "text": text, "model": model}
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read().decode("utf-8", "replace")).get("error", {}).get("message", "")
            except Exception:
                detail = ""
            if e.code in (404, 503):
                last = "model %s unavailable (HTTP %s)" % (model, e.code)
                continue
            if e.code in (400, 401, 403):
                return {"ok": False, "error": "API rejected the request (HTTP %s): %s" % (e.code, (detail or "check GEMINI_API_KEY")[:220])}
            if e.code == 429:
                return {"ok": False, "error": "Gemini quota/rate limit reached (HTTP 429). Wait a bit or use a paid key. Last model tried: %s" % model}
            last = "HTTP %s: %s" % (e.code, detail[:200])
        except Exception as e:  # noqa: BLE001
            last = "%s: %s" % (type(e).__name__, e)
    return {"ok": False, "error": "AI failed after model fallbacks. Last error: %s" % last}


def cached_generate(cache_key, prompt, timeout=120):
    """generate() with a disk cache keyed by cache_key."""
    ck = hashlib.sha256(cache_key.encode("utf-8")).hexdigest()
    hit = _cache_get(ck)
    if hit is not None:
        hit = dict(hit)
        hit["cached"] = True
        return hit
    out = generate(prompt, timeout=timeout)
    if out.get("ok"):
        _cache_put(ck, out)
    return out


# --------------------------------------------------------------------------
# context builders
# --------------------------------------------------------------------------
def report_context(r, max_chars=MAX_CONTEXT_CHARS):
    """Compact, de-identified text summary of a scan report for the model."""
    lines = []
    m = r.get("meta", {})
    s = r.get("score", {})
    lines.append("APK: %s (%s) v%s (%s)" % (
        m.get("app_label") or "?", m.get("package") or "?",
        m.get("version_name") or "?", m.get("version_code") or "?"))
    lines.append("Risk score: %s/100 grade %s" % (s.get("risk"), s.get("grade")))
    v = r.get("verdict") or {}
    if v:
        lines.append("Heuristic family verdict: %s (confidence %s%%)" % (v.get("family"), v.get("confidence")))
    perm = r.get("permissions", {})
    dangerous = [e["name"].replace("android.permission.", "")
                 for e in perm.get("entries", []) if e.get("group") in ("dangerous", "special")]
    lines.append("Dangerous/special permissions: %s" % (", ".join(dangerous[:40]) or "none"))
    flags = perm.get("flags") or []
    for f in flags[:6]:
        lines.append("PERM-FLAG: %s - %s" % (f.get("title"), f.get("note", "")[:160]))
    lines.append("Trackers/SDKs: %s" % ", ".join(t["name"] for t in (r.get("trackers") or [])[:15]) or "none")
    ep = r.get("endpoints", {}).get("groups", [])
    for g in ep:
        hosts = [i["host"] for i in g.get("items", [])[:12]]
        lines.append("Endpoints[%s]: %s" % (g["kind"], ", ".join(hosts)))
    exf = r.get("exfiltration") or {}
    if exf.get("note"):
        lines.append("Exfiltration note: %s" % exf["note"])
    pk = r.get("packers") or []
    if pk:
        lines.append("PACKERS detected: %s" % ", ".join(p.get("family") or p for p in pk))
    tp = r.get("tamper") or []
    if tp:
        lines.append("TAMPER markers: %s" % ", ".join(t.get("name") or t for t in tp))
    cv = r.get("cve") or []
    for c in cv[:12]:
        lines.append("CVE-HIT: %s %s - %s" % (c.get("lib"), c.get("version"), c.get("cve")))
    lines.append("")
    lines.append("Key findings (critical/high first):")
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    fs = sorted(r.get("findings", []), key=lambda f: sev_rank.get(f.get("severity"), 9))
    for f in fs[:60]:
        lines.append("- [%s/%s] %s | value=%s | file=%s:%s | note=%s" % (
            f.get("severity"), f.get("group"), f.get("title"),
            (f.get("value") or "")[:110], (f.get("file") or "")[:70], f.get("line"),
            (f.get("note") or "")[:140]))
    text = "\n".join(lines)
    return text[:max_chars]


def finding_context(f):
    return json.dumps({
        "severity": f.get("severity"), "group": f.get("group"),
        "category": f.get("category"), "title": f.get("title"),
        "value": (f.get("value") or "")[:200], "file": f.get("file"),
        "line": f.get("line"), "context": (f.get("context") or "")[:200],
        "note": f.get("note"),
    }, ensure_ascii=False)


# --------------------------------------------------------------------------
# feature prompts
# --------------------------------------------------------------------------
def ai_verdict(r):
    ctx = report_context(r, max_chars=10000)
    prompt = (
        "You are a senior Android security analyst reviewing a static-analysis report of one APK.\n"
        "Write a verdict for a non-technical investigator.\n"
        "Return STRICT JSON only (no markdown fences), with keys:\n"
        '{"verdict_headline": "<max 12 words>", "plain_summary": "<4-6 sentences, plain language", '
        '"fraud_likelihood": <0-100 int>, "key_reasons": ["<reason>", ...max 6], '
        '"recommendation": "<1-2 sentences: install/avoid/verify>", '
        '"legit_possibility": "<one sentence: could this be a legit app and why>"}\n'
        "Base everything ONLY on the data below. Never invent URLs, hashes or facts.\n\n"
        "SCAN DATA:\n" + ctx
    )
    out = cached_generate("verdict|%s|%s" % (r.get("meta", {}).get("apk_sha256", ""), ctx[:400]), prompt)
    if out.get("ok"):
        out["data"] = _parse_json_lenient(out["text"])
    return out


def ai_explain_finding(f, report_digest=""):
    prompt = (
        "Explain this single static-analysis finding from an Android APK to a non-technical person.\n"
        "Answer in this exact format, 5 short lines total:\n"
        "WHAT: what the finding means technically (1-2 sentences)\n"
        "WHY IT MATTERS: real-world risk (1-2 sentences)\n"
        "FALSE-POSITIVE CHANCE: <low|medium|high> + one sentence why\n"
        "WHAT TO DO: concrete next step\n"
        "VERDICT-WEIGHT: <ignore|minor|significant|critical> for the overall risk picture\n\n"
        "FINDING:\n" + finding_context(f) + ("\n\nAPP CONTEXT:\n" + report_digest[:1500] if report_digest else "")
    )
    return cached_generate("explain|%s|%s" % (f.get("title"), f.get("value", "")[:80]), prompt)


def ai_triage(r):
    ctx = report_context(r, max_chars=12000)
    prompt = (
        "You are triaging an Android APK static-analysis report. Most findings are noise.\n"
        "Identify the findings that ACTUALLY matter for deciding if this app is malicious or unsafe.\n"
        "Return STRICT JSON only: {\"important\": [{\"title\": \"<exact title from list>\", "
        "\"why\": \"<1 sentence>\"}, ...max 8], \"noise_summary\": \"<2 sentences about what was filtered out>\"}\n"
        "Use only findings present in the data below, titles copied EXACTLY.\n\n"
        "SCAN DATA:\n" + ctx
    )
    out = cached_generate("triage|%s|%s" % (r.get("meta", {}).get("apk_sha256", ""), ctx[:400]), prompt)
    if out.get("ok"):
        out["data"] = _parse_json_lenient(out["text"])
    return out


def ai_chat(r, question):
    ctx = report_context(r)
    prompt = (
        "You are an APK security co-analyst. Answer the user's question using ONLY the scan data "
        "below. If the data does not contain the answer, say so. Keep it under 200 words, plain "
        "language, no markdown tables.\n\nSCAN DATA:\n" + ctx + "\n\nQUESTION: " + question
    )
    return cached_generate("chat|%s|%s" % (r.get("meta", {}).get("apk_sha256", ""), question[:200]), prompt)


def ai_code_explain(code, question=""):
    snippet = code[:MAX_SNIPPET_CHARS]
    prompt = (
        "This is decompiled Android code (jadx/smali) from an APK under analysis. "
        "Explain what it does, note anything suspicious (obfuscation, crypto, exfiltration, "
        "anti-analysis, patch hooks), and rewrite any obvious logic in plain language.\n"
        + ("Specific question: " + question + "\n" if question else "")
        + "\nCODE:\n" + snippet
    )
    return cached_generate("code|%s|%s" % (hashlib.sha256(snippet.encode()).hexdigest()[:32], question[:100]), prompt)


def ai_hindi_summary(r):
    ctx = report_context(r, max_chars=9000)
    prompt = (
        "Write a summary of this APK security scan in simple HINDI (Devanagari script), "
        "8 short lines, for a non-technical phone user. Cover: app kya karti hai, kitni khatarnak hai, "
        "kaunse permissions sensitive hain, data kahan bhejti hai, aur final advice (install/avoid/verify). "
        "Use ONLY the data below.\n\nSCAN DATA:\n" + ctx
    )
    return cached_generate("hindi|%s" % r.get("meta", {}).get("apk_sha256", ""), prompt)


def ai_case_file(r):
    ctx = report_context(r, max_chars=MAX_CONTEXT_CHARS)
    prompt = (
        "Write a complete investigation case file (markdown) for this APK static-analysis scan, "
        "as if handing to another analyst. Sections: 1) Executive summary, 2) App identity & build "
        "artifacts (package, version, signing, packers, frameworks), 3) Network behavior (endpoints by "
        "purpose), 4) Sensitive capabilities (permissions + code evidence), 5) Findings assessment "
        "(which findings matter and why), 6) Fraud/malware assessment (family, confidence, reasons), "
        "7) Indicators of compromise (IoCs: hosts, keys found, package), 8) Recommended actions. "
        "Be factual, cite file paths from the data, do not invent facts. Max 700 words.\n\n"
        "SCAN DATA:\n" + ctx
    )
    return cached_generate("casefile|%s" % r.get("meta", {}).get("apk_sha256", ""), prompt, timeout=180)


def _parse_json_lenient(text):
    """Best-effort JSON extraction from an LLM response."""
    if not text:
        return None
    t = text.strip()
    t = re.sub(r"^```(?:json)?|```$", "", t, flags=re.M).strip()
    try:
        return json.loads(t)
    except Exception:
        pass
    m = re.search(r"\{.*\}", t, re.S)
    if m:
        try:
            return json.loads(m.group(0))
        except Exception:
            return None
    return None
