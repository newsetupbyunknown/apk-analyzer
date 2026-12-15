"""
main.py - FastAPI application for the APK Security Analyzer (v2.0).

Flow:
  POST  /analyze                 upload -> SHA-cache check -> background job
  POST  /analyze_url             scan directly from an APK download URL
  GET   /analysis/{id}           progress page (polls /api/analysis/{id})
  GET   /report/{id}             full HTML report
  GET   /api/report/{id}         JSON report
  GET   /history                 recent scans
  GET   /diff                    compare two stored scans (instant, no re-scan)
  GET   /browse/{id}             decompiled source browser (tree / file / grep)
  GET   /browse/{id}/source.zip  download the decompiled sources
  GET   /tools                   system page (URLs, QR, storage, AI status)
  POST  /api/ai/*                optional Gemini-powered analysis (env key only)

Everything except the /api/ai/* endpoints works 100% offline.
"""
import io
import ipaddress
import json
import os
import shutil
import socket
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import ai as AIMOD
import decompiler
from scanner import analyze as scan_analyze
from scanner import TEXT_EXTS

APP_VERSION = "2.0.0"

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", "/tmp/apk-analyzer"))
WORK_DIR = DATA_DIR / "work"
REPORT_DIR = DATA_DIR / "reports"
CACHE_DIR = DATA_DIR / "cache"
for _d in (WORK_DIR, REPORT_DIR, CACHE_DIR):
    _d.mkdir(parents=True, exist_ok=True)

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "300"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
ALLOWED_SUFFIX = {".apk", ".apks", ".xapk", ".apkm", ".zip"}
RETENTION_HOURS = float(os.environ.get("RETENTION_HOURS", "24"))
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "1"))
CACHE_ENABLED = os.environ.get("CACHE_ENABLED", "1") != "0"
DEFAULT_MODE = os.environ.get("SCAN_MODE", "deep")
ALLOW_PRIVATE_URLS = os.environ.get("ALLOW_PRIVATE_URLS", "0") == "1"
FETCH_TIMEOUT_SEC = int(os.environ.get("FETCH_TIMEOUT_SEC", "300"))

app = FastAPI(title="APK Security Analyzer", version=APP_VERSION,
              docs_url="/docs", redoc_url=None)
templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.filters["hsize"] = decompiler.human_size
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

JOBS = {}
JOBS_LOCK = threading.Lock()
EXECUTOR = ThreadPoolExecutor(max_workers=max(1, MAX_CONCURRENT_SCANS))


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha256_file(path):
    import hashlib

    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# job runner
# --------------------------------------------------------------------------
def _new_job(job_id, filename, size, mode):
    return {
        "id": job_id,
        "filename": filename,
        "size": size,
        "status": "queued",
        "stage": "Queued",
        "pct": 0,
        "error": None,
        "log": [],
        "created": _now_iso(),
        "finished": None,
        "mode": mode,
    }


def run_job(job_id, apk_path, original_name, mode=None, upload_sha=None):
    job = JOBS.get(job_id)
    if job is None:
        return
    workdir = WORK_DIR / job_id
    mode = mode or job.get("mode") or DEFAULT_MODE

    def cb(pct, msg):
        with JOBS_LOCK:
            job["pct"] = max(job.get("pct", 0), pct)
            job["stage"] = msg
            job["log"].append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))
            if len(job["log"]) > 300:
                del job["log"][:-300]

    t0 = time.time()
    try:
        with JOBS_LOCK:
            job["status"] = "running"
        pipeline = decompiler.DecompilerPipeline(apk_path, workdir, cb, mode=mode)
        result = pipeline.run()
        cb(97, "Compiling report...")
        report = scan_analyze(result, cb)
        report["meta"]["job_id"] = job_id
        report["meta"]["duration_sec"] = round(time.time() - t0, 1)
        report["meta"]["scanned_at"] = _now_iso()
        sha = result.get("apk_sha256")
        report["meta"]["apk_sha256"] = sha
        out = REPORT_DIR / ("%s.json" % job_id)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False)
        # populate the SHA cache so re-uploads are instant (keyed on the exact
        # uploaded file; for single-APK uploads that equals the base.apk hash)
        cache_key = upload_sha or sha
        if CACHE_ENABLED and cache_key:
            try:
                with open(CACHE_DIR / ("%s.json" % cache_key), "w", encoding="utf-8") as f:
                    json.dump(report, f, ensure_ascii=False)
            except Exception:
                pass
        with JOBS_LOCK:
            job["status"] = "done"
            job["stage"] = "Analysis complete"
            job["pct"] = 100
            job["finished"] = _now_iso()
            job["duration"] = report["meta"]["duration_sec"]
            job["summary"] = {
                "score": report["score"]["risk"],
                "grade": report["score"]["grade"],
                "package": report["meta"].get("package"),
                "app_label": report["meta"].get("app_label"),
                "findings": len(report["findings"]),
                "verdict": (report.get("verdict") or {}).get("family"),
            }
        # free the original upload; keep decompiled output for the retention window
        try:
            os.remove(apk_path)
        except OSError:
            pass
    except Exception as e:  # noqa: BLE001
        tb = traceback.format_exc()[-1200:]
        with JOBS_LOCK:
            job["status"] = "error"
            job["error"] = "%s" % e
            job["error_detail"] = tb
            job["finished"] = _now_iso()
        job["log"].append("[ERROR] %s" % e)


def _serve_from_cache(job_id, sha, filename, size):
    """Try to fulfill an upload instantly from the SHA-256 cache."""
    cached_path = CACHE_DIR / ("%s.json" % sha)
    if not CACHE_ENABLED or not cached_path.is_file():
        return False
    try:
        with open(cached_path, "r", encoding="utf-8") as f:
            report = json.load(f)
    except Exception:
        return False
    report["meta"]["job_id"] = job_id
    report["meta"]["cached_from_sha"] = sha
    report["meta"]["cached_at"] = _now_iso()
    report["meta"]["filename"] = filename
    try:
        with open(REPORT_DIR / ("%s.json" % job_id), "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False)
    except Exception:
        return False
    job = _new_job(job_id, filename, size, report["meta"].get("scan_mode", "deep"))
    job.update({
        "status": "done", "stage": "Cache hit - instant result", "pct": 100,
        "finished": _now_iso(),
        "duration": 0,
        "summary": {
            "score": report["score"]["risk"], "grade": report["score"]["grade"],
            "package": report["meta"].get("package"),
            "app_label": report["meta"].get("app_label"),
            "findings": len(report["findings"]),
            "verdict": (report.get("verdict") or {}).get("family"),
            "cached": True,
        },
        "log": ["[%s] SHA-256 cache hit (%s...) - no re-scan needed"
                % (time.strftime("%H:%M:%S"), sha[:12])],
    })
    with JOBS_LOCK:
        JOBS[job_id] = job
    return True


# --------------------------------------------------------------------------
# janitor (retention)
# --------------------------------------------------------------------------
def janitor():
    while True:
        time.sleep(600)
        now = time.time()
        try:
            for d in list(WORK_DIR.iterdir()):
                if d.is_dir() and now - d.stat().st_mtime > RETENTION_HOURS * 3600:
                    with JOBS_LOCK:
                        j = JOBS.get(d.name)
                        if j and j.get("status") == "running":
                            continue
                    shutil.rmtree(d, ignore_errors=True)
            for f in list(REPORT_DIR.iterdir()):
                if f.is_file() and now - f.stat().st_mtime > RETENTION_HOURS * 3600:
                    f.unlink(missing_ok=True)
                    with JOBS_LOCK:
                        JOBS.pop(f.stem, None)
            for f in list(CACHE_DIR.iterdir()):
                if f.is_file() and now - f.stat().st_mtime > 7 * 24 * 3600:
                    f.unlink(missing_ok=True)
            for f in list((DATA_DIR / "ai_cache").iterdir()) if (DATA_DIR / "ai_cache").is_dir() else []:
                if f.is_file() and now - f.stat().st_mtime > 7 * 24 * 3600:
                    f.unlink(missing_ok=True)
        except Exception:
            pass


threading.Thread(target=janitor, daemon=True).start()


# --------------------------------------------------------------------------
# routes: core
# --------------------------------------------------------------------------
@app.get("/healthz")
def health():
    return {"status": "ok", "version": APP_VERSION,
            "ai_enabled": AIMOD.enabled(),
            "jobs_active": sum(1 for j in JOBS.values() if j.get("status") == "running")}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "max_upload_mb": MAX_UPLOAD_MB,
         "allowed": " ".join(sorted(ALLOWED_SUFFIX)), "version": APP_VERSION,
         "retention_hours": int(RETENTION_HOURS), "ai_ready": AIMOD.enabled(),
         "default_mode": DEFAULT_MODE, "cache_enabled": CACHE_ENABLED},
    )


@app.post("/analyze")
async def analyze_upload(request: Request, file: UploadFile = File(...),
                         mode: str = Form("deep"), refresh: str = Form("")):
    name = Path(file.filename or "").name
    suffix = Path(name).suffix.lower()
    if suffix not in ALLOWED_SUFFIX:
        raise HTTPException(status_code=400,
                            detail="Unsupported file type. Upload .apk, .apks, .xapk, .apkm or .zip")
    mode = mode if mode in ("fast", "deep") else DEFAULT_MODE
    job_id = uuid.uuid4().hex[:12]
    dest_dir = WORK_DIR / job_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    apk_path = dest_dir / ("upload" + suffix)

    size = 0
    try:
        with open(apk_path, "wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="File exceeds the %d MB limit" % MAX_UPLOAD_MB,
                    )
                out.write(chunk)
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except Exception as e:  # noqa: BLE001
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail="Failed to store upload: %s" % e)

    if size == 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Empty file")

    if refresh.lower() not in ("1", "true", "yes"):
        sha = _sha256_file(apk_path)
        if _serve_from_cache(job_id, sha, name, size):
            return {"id": job_id, "redirect": "/analysis/%s" % job_id, "cached": True}

    with JOBS_LOCK:
        JOBS[job_id] = _new_job(job_id, name, size, mode)
    EXECUTOR.submit(run_job, job_id, str(apk_path), name, mode, sha)
    return {"id": job_id, "redirect": "/analysis/%s" % job_id, "cached": False}


@app.get("/analysis/{job_id}", response_class=HTMLResponse)
def analysis_page(request: Request, job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Unknown analysis id")
    return templates.TemplateResponse(
        "progress.html", {"request": request, "job": job, "job_id": job_id}
    )


@app.get("/api/analysis/{job_id}")
def analysis_status(job_id: str):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Unknown analysis id")
    return {
        "id": job["id"],
        "filename": job["filename"],
        "size": job["size"],
        "status": job["status"],
        "stage": job["stage"],
        "pct": job["pct"],
        "error": job["error"],
        "log": job["log"][-40:],
        "created": job["created"],
        "finished": job["finished"],
        "duration": job.get("duration"),
        "summary": job.get("summary"),
    }


# --------------------------------------------------------------------------
# scan from URL
# --------------------------------------------------------------------------
def _url_guard_ok(url):
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "Only http/https URLs are supported."
    if ALLOW_PRIVATE_URLS:
        return None
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or 443, proto=socket.IPPROTO_TCP)
    except Exception as e:  # noqa: BLE001
        return "Cannot resolve host: %s" % e
    for info in infos:
        ip = info[4][0]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if (addr.is_private or addr.is_loopback or addr.is_link_local
                or addr.is_reserved or addr.is_multicast):
            return "Host resolves to a private/reserved address (%s) - blocked. " \
                   "Set ALLOW_PRIVATE_URLS=1 to allow." % ip
    return None


def _download_url_job(job_id, url, mode):
    job = JOBS.get(job_id)
    if job is None:
        return
    dest_dir = WORK_DIR / job_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        with JOBS_LOCK:
            job["status"] = "running"
            job["stage"] = "Downloading..."
        name = os.path.basename(urllib.parse.urlparse(url).path) or "downloaded.apk"
        name = Path(name).name
        suffix = Path(name).suffix.lower()
        if suffix not in ALLOWED_SUFFIX:
            name = name + ".apk"
            suffix = ".apk"
        apk_path = dest_dir / ("download" + suffix)
        req = urllib.request.Request(url, headers={"User-Agent": "APK-Security-Analyzer/2.0"})
        size = 0
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SEC) as resp, \
                open(apk_path, "wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise ValueError("Download exceeds the %d MB limit" % MAX_UPLOAD_MB)
                out.write(chunk)
                if size % (16 * 1024 * 1024) < 1024 * 1024:
                    with JOBS_LOCK:
                        job["pct"] = min(8, job.get("pct", 0) + 1)
                        msg = "Downloaded %s..." % decompiler.human_size(size)
                        job["stage"] = msg
                        job["log"].append("[%s] %s" % (time.strftime("%H:%M:%S"), msg))
        # basic sanity: must look like a zip (PK header)
        with open(apk_path, "rb") as f:
            if f.read(2) != b"PK":
                raise ValueError("Downloaded file is not a valid APK/ZIP (missing PK header)")
        run_job(job_id, str(apk_path), name, mode, upload_sha=_sha256_file(apk_path))
    except Exception as e:  # noqa: BLE001
        with JOBS_LOCK:
            job["status"] = "error"
            job["error"] = "%s" % e
            job["finished"] = _now_iso()
        job["log"].append("[ERROR] %s" % e)


@app.post("/analyze_url")
async def analyze_url(request: Request, url: str = Form(...), mode: str = Form("deep")):
    url = (url or "").strip()
    mode = mode if mode in ("fast", "deep") else DEFAULT_MODE
    err = _url_guard_ok(url)
    if err:
        raise HTTPException(status_code=400, detail=err)
    job_id = uuid.uuid4().hex[:12]
    with JOBS_LOCK:
        JOBS[job_id] = _new_job(job_id, url.split("/")[-1] or url, 0, mode)
        JOBS[job_id]["log"].append("[%s] URL scan requested" % time.strftime("%H:%M:%S"))
    EXECUTOR.submit(_download_url_job, job_id, url, mode)
    return {"id": job_id, "redirect": "/analysis/%s" % job_id}


# --------------------------------------------------------------------------
# reports
# --------------------------------------------------------------------------
def _load_report(job_id):
    path = REPORT_DIR / ("%s.json" % job_id)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found (expired or failed scan)")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.get("/report/{job_id}", response_class=HTMLResponse)
def report_page(request: Request, job_id: str):
    report = _load_report(job_id)
    return templates.TemplateResponse(
        "report.html", {"request": request, "r": report, "job_id": job_id,
                        "ai_ready": AIMOD.enabled(), "version": APP_VERSION}
    )


@app.get("/api/report/{job_id}")
def report_json(job_id: str):
    return JSONResponse(content=_load_report(job_id))


@app.get("/api/report/{job_id}/download")
def report_download(job_id: str):
    path = REPORT_DIR / ("%s.json" % job_id)
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(path, media_type="application/json",
                        filename="apk-security-report-%s.json" % job_id)


# --------------------------------------------------------------------------
# history
# --------------------------------------------------------------------------
def _history_items(limit=100):
    items = []
    for path in sorted(REPORT_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
        try:
            with open(path, "r", encoding="utf-8") as f:
                r = json.load(f)
            items.append({
                "id": r["meta"].get("job_id") or path.stem,
                "filename": r["meta"].get("filename"),
                "package": r["meta"].get("package"),
                "app_label": r["meta"].get("app_label"),
                "score": r["score"]["risk"],
                "grade": r["score"]["grade"],
                "scanned_at": r["meta"].get("scanned_at"),
                "cached": bool(r["meta"].get("cached_from_sha")),
                "verdict": (r.get("verdict") or {}).get("family"),
            })
        except Exception:
            continue
    return items


@app.get("/history", response_class=HTMLResponse)
def history(request: Request):
    items = _history_items()
    running = []
    with JOBS_LOCK:
        for j in JOBS.values():
            if j.get("status") in ("queued", "running"):
                running.append({"id": j["id"], "filename": j["filename"],
                                "status": j["status"], "stage": j["stage"],
                                "pct": j["pct"]})
    return templates.TemplateResponse(
        "history.html", {"request": request, "items": items, "running": running}
    )


@app.delete("/api/analysis/{job_id}")
def delete_job(job_id: str):
    with JOBS_LOCK:
        j = JOBS.pop(job_id, None)
    if j and j.get("status") == "running":
        with JOBS_LOCK:
            JOBS[job_id] = j
        raise HTTPException(status_code=409, detail="Job is still running")
    shutil.rmtree(WORK_DIR / job_id, ignore_errors=True)
    (REPORT_DIR / ("%s.json" % job_id)).unlink(missing_ok=True)
    return {"deleted": job_id}


# --------------------------------------------------------------------------
# diff (instant - compares two STORED reports)
# --------------------------------------------------------------------------
def _host_set(r):
    out = set()
    for g in (r.get("endpoints") or {}).get("groups", []):
        for item in g.get("items", []):
            out.add(item.get("host", ""))
    return {h for h in out if h}


def _diff_reports(a, b):
    perms_a = {e["name"] for e in (a.get("permissions") or {}).get("entries", [])}
    perms_b = {e["name"] for e in (b.get("permissions") or {}).get("entries", [])}
    hosts_a, hosts_b = _host_set(a), _host_set(b)
    trackers_a = {t["name"] for t in a.get("trackers") or []}
    trackers_b = {t["name"] for t in b.get("trackers") or []}
    find_a = {(f["category"], f["title"]) for f in a.get("findings") or []}
    find_b = {(f["category"], f["title"]) for f in b.get("findings") or []}
    sev_of = {}
    for f in b.get("findings") or []:
        sev_of[(f["category"], f["title"])] = f["severity"]
    for f in a.get("findings") or []:
        sev_of.setdefault((f["category"], f["title"]), f["severity"])
    sa, sb = a.get("score", {}).get("risk"), b.get("score", {}).get("risk")
    return {
        "a": {"id": a["meta"].get("job_id"), "label": a["meta"].get("app_label")
              or a["meta"].get("filename"), "package": a["meta"].get("package"),
              "version": a["meta"].get("version_name"), "score": sa,
              "grade": a.get("score", {}).get("grade"),
              "verdict": (a.get("verdict") or {}).get("family")},
        "b": {"id": b["meta"].get("job_id"), "label": b["meta"].get("app_label")
              or b["meta"].get("filename"), "package": b["meta"].get("package"),
              "version": b["meta"].get("version_name"), "score": sb,
              "grade": b.get("score", {}).get("grade"),
              "verdict": (b.get("verdict") or {}).get("family")},
        "score_delta": (sb - sa) if (isinstance(sa, int) and isinstance(sb, int)) else None,
        "permissions": {"added": sorted(perms_b - perms_a), "removed": sorted(perms_a - perms_b)},
        "hosts": {"added": sorted(hosts_b - hosts_a), "removed": sorted(hosts_a - hosts_b)},
        "trackers": {"added": sorted(trackers_b - trackers_a),
                     "removed": sorted(trackers_a - trackers_b)},
        "findings": {
            "added": [{"category": c, "title": t, "severity": sev_of.get((c, t))}
                      for c, t in sorted(find_b - find_a)],
            "removed": [{"category": c, "title": t, "severity": sev_of.get((c, t))}
                        for c, t in sorted(find_a - find_b)],
        },
        "cve": {"added": sorted(
            {"%s %s (%s)" % (c["lib"], c["version"], c["cve"]) for c in b.get("cve") or []} -
            {"%s %s (%s)" % (c["lib"], c["version"], c["cve"]) for c in a.get("cve") or []}),
            "removed": sorted(
            {"%s %s (%s)" % (c["lib"], c["version"], c["cve"]) for c in a.get("cve") or []} -
            {"%s %s (%s)" % (c["lib"], c["version"], c["cve"]) for c in b.get("cve") or []})},
    }


@app.get("/diff", response_class=HTMLResponse)
def diff_page(request: Request):
    return templates.TemplateResponse(
        "diff.html", {"request": request, "items": _history_items(),
                      "a": None, "d": None}
    )


@app.get("/diff/{a_id}/{b_id}", response_class=HTMLResponse)
def diff_result(request: Request, a_id: str, b_id: str):
    d = _diff_reports(_load_report(a_id), _load_report(b_id))
    return templates.TemplateResponse(
        "diff.html", {"request": request, "items": _history_items(), "a": d, "d": d}
    )


@app.get("/api/diff/{a_id}/{b_id}")
def diff_api(a_id: str, b_id: str):
    return JSONResponse(content=_diff_reports(_load_report(a_id), _load_report(b_id)))


# --------------------------------------------------------------------------
# decompiled source browser
# --------------------------------------------------------------------------
def _browse_base(job_id):
    wd = WORK_DIR / job_id
    if not wd.is_dir():
        raise HTTPException(status_code=404, detail="Decompiled sources expired or unknown id")
    for sub in ("jadx", "apktool"):
        if (wd / sub).is_dir():
            return wd, wd / sub, sub
    raise HTTPException(status_code=404, detail="No decompiled sources stored for this scan")


def _safe_path(base, rel):
    p = (base / rel).resolve()
    try:
        p.relative_to(base.resolve())
    except ValueError:
        return None
    return p


@app.get("/browse/{job_id}", response_class=HTMLResponse)
def browse_page(request: Request, job_id: str):
    wd, base, label = _browse_base(job_id)
    return templates.TemplateResponse(
        "browse.html", {"request": request, "job_id": job_id, "root": label,
                        "report_id": job_id}
    )


@app.get("/api/browse/{job_id}/ls")
def browse_ls(job_id: str, path: str = ""):
    wd, base, label = _browse_base(job_id)
    p = _safe_path(base, path or "")
    if p is None or not p.is_dir():
        raise HTTPException(status_code=400, detail="Invalid path")
    dirs, files = [], []
    try:
        for child in sorted(p.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower())):
            rel = str(child.relative_to(base))
            if child.is_dir():
                dirs.append({"name": child.name, "path": rel})
            else:
                try:
                    files.append({"name": child.name, "path": rel,
                                  "size": child.stat().st_size})
                except OSError:
                    pass
            if len(dirs) + len(files) > 2000:
                break
    except OSError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"path": str(p.relative_to(base)), "label": label, "dirs": dirs, "files": files}


@app.get("/api/browse/{job_id}/file")
def browse_file(job_id: str, path: str):
    wd, base, label = _browse_base(job_id)
    p = _safe_path(base, path)
    if p is None or not p.is_file():
        raise HTTPException(status_code=404, detail="File not found")
    size = p.stat().st_size
    with open(p, "rb") as f:
        head = f.read(8000)
        if b"\x00" in head:
            return {"binary": True, "size": size, "path": path}
        f.seek(0)
        data = f.read(400 * 1024)
    return {"binary": False, "size": size, "path": path,
            "content": data.decode("utf-8", "replace"),
            "truncated": size > 400 * 1024}


@app.get("/api/browse/{job_id}/search")
def browse_search(job_id: str, q: str, path: str = "", regex: str = "0",
                  case_sensitive: str = "0"):
    import re as _re

    wd, base, label = _browse_base(job_id)
    if len(q) < 2:
        raise HTTPException(status_code=400, detail="Enter at least 2 characters")
    p = _safe_path(base, path or "")
    if p is None or not p.is_dir():
        raise HTTPException(status_code=400, detail="Invalid path")
    if regex == "1":
        try:
            rx = _re.compile(q, 0 if case_sensitive == "1" else _re.I)
        except _re.error as e:
            raise HTTPException(status_code=400, detail="Invalid regex: %s" % e)
    else:
        rx = _re.compile(_re.escape(q), 0 if case_sensitive == "1" else _re.I)
    results = []
    files_searched = 0
    truncated = False
    MAX_FILES = 1500
    MAX_RESULTS = 300
    for dirpath, dirnames, filenames in os.walk(p):
        dirnames.sort()
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.suffix.lower() not in TEXT_EXTS and fn.lower() != "androidmanifest.xml":
                continue
            try:
                if fp.stat().st_size > 2 * 1024 * 1024:
                    continue
            except OSError:
                continue
            files_searched += 1
            if files_searched > MAX_FILES:
                truncated = True
                break
            try:
                text = fp.read_text(errors="replace")
            except Exception:
                continue
            for i, line in enumerate(text.split("\n"), 1):
                if rx.search(line):
                    results.append({
                        "file": str(fp.relative_to(base)),
                        "line": i, "text": line.strip()[:240],
                    })
                    if len(results) >= MAX_RESULTS:
                        truncated = True
                        break
            if truncated:
                break
        if truncated:
            break
    return {"results": results, "files_searched": files_searched,
            "truncated": truncated, "query": q, "regex": regex == "1"}


@app.get("/browse/{job_id}/source.zip")
def browse_source_zip(job_id: str):
    wd, base, label = _browse_base(job_id)
    out_zip = wd / "source.zip"
    if not out_zip.is_file():
        total = sum(f.stat().st_size for f in base.rglob("*") if f.is_file())
        if total > 1.5 * 1024 ** 3:
            raise HTTPException(status_code=413, detail="Decompiled tree too large to zip")
        with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
            for f in base.rglob("*"):
                if f.is_file():
                    z.write(f, str(f.relative_to(base)))
    return FileResponse(out_zip, media_type="application/zip",
                        filename="decompiled-source-%s.zip" % job_id)


# --------------------------------------------------------------------------
# tools / system page
# --------------------------------------------------------------------------
def _lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))  # no data is sent; UDP connect only picks the route
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


def _dir_size_mb(path):
    total = 0
    p = Path(path)
    if not p.is_dir():
        return 0
    for f in p.rglob("*"):
        try:
            if f.is_file():
                total += f.stat().st_size
        except OSError:
            continue
    return round(total / (1024 * 1024), 1)


@app.get("/tools", response_class=HTMLResponse)
def tools_page(request: Request):
    cache_entries = len(list(CACHE_DIR.glob("*.json")))
    ctx = {
        "request": request,
        "version": APP_VERSION,
        "data_dir": str(DATA_DIR),
        "retention_hours": int(RETENTION_HOURS),
        "max_upload_mb": MAX_UPLOAD_MB,
        "default_mode": DEFAULT_MODE,
        "cache_enabled": CACHE_ENABLED,
        "cache_entries": cache_entries,
        "reports_count": len(list(REPORT_DIR.glob("*.json"))),
        "reports_mb": _dir_size_mb(REPORT_DIR),
        "work_mb": _dir_size_mb(WORK_DIR),
        "ai": {"enabled": AIMOD.enabled(),
               "model": AIMOD.DEFAULT_MODEL_CHAIN[0],
               "hint": "GEMINI_API_KEY env var (never stored in files)"},
        "local_url": "http://127.0.0.1:8000",
        "lan_ips": _lan_ips(),
    }
    return templates.TemplateResponse("tools.html", ctx)


@app.get("/tools/qr.svg")
def tools_qr(request: Request, url: str = ""):
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return JSONResponse({"detail": "qrcode package not installed"}, status_code=501)
    url = (url or "").strip() or str(request.base_url).rstrip("/") or "http://127.0.0.1:8000"
    img = qrcode.make(url, image_factory=qrcode.image.svg.SvgPathImage,
                      box_size=16, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return Response(buf.getvalue(), media_type="image/svg+xml")


@app.post("/api/tools/clear-cache")
def tools_clear_cache():
    n = 0
    for f in CACHE_DIR.glob("*.json"):
        f.unlink(missing_ok=True)
        n += 1
    return {"cleared": n}


@app.post("/api/tools/clear-ai-cache")
def tools_clear_ai_cache():
    d = DATA_DIR / "ai_cache"
    n = 0
    if d.is_dir():
        for f in d.glob("*.json"):
            f.unlink(missing_ok=True)
            n += 1
    return {"cleared": n}


# --------------------------------------------------------------------------
# optional AI endpoints (Gemini; key via GEMINI_API_KEY env only)
# --------------------------------------------------------------------------
@app.post("/api/ai/verdict/{job_id}")
def api_ai_verdict(job_id: str):
    out = AIMOD.ai_verdict(_load_report(job_id))
    return JSONResponse(out)


@app.post("/api/ai/triage/{job_id}")
def api_ai_triage(job_id: str):
    out = AIMOD.ai_triage(_load_report(job_id))
    return JSONResponse(out)


@app.post("/api/ai/hindi/{job_id}")
def api_ai_hindi(job_id: str):
    out = AIMOD.ai_hindi_summary(_load_report(job_id))
    return JSONResponse(out)


@app.post("/api/ai/chat/{job_id}")
async def api_ai_chat(job_id: str, request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="JSON body with 'question' required")
    q = (body.get("question") or "").strip()
    if not q:
        raise HTTPException(status_code=400, detail="Empty question")
    out = AIMOD.ai_chat(_load_report(job_id), q[:2000])
    return JSONResponse(out)


@app.post("/api/ai/explain/{job_id}")
async def api_ai_explain(job_id: str, request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="JSON body with finding required")
    out = AIMOD.ai_explain_finding(body, report_digest=job_id)
    return JSONResponse(out)


@app.post("/api/ai/code/{job_id}")
async def api_ai_code(job_id: str, request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="JSON body with 'code' required")
    code = (body.get("code") or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="Empty code snippet")
    out = AIMOD.ai_code_explain(code, (body.get("question") or "").strip()[:500])
    return JSONResponse(out)


@app.post("/api/ai/casefile/{job_id}")
def api_ai_casefile(job_id: str):
    out = AIMOD.ai_case_file(_load_report(job_id))
    if out.get("ok"):
        try:
            (DATA_DIR / "ai_cache" / ("casefile_%s.md" % job_id)).write_text(
                out["text"], encoding="utf-8")
        except Exception:
            pass
    return JSONResponse(out)


@app.get("/api/ai/casefile/{job_id}/download")
def api_ai_casefile_download(job_id: str):
    p = DATA_DIR / "ai_cache" / ("casefile_%s.md" % job_id)
    if not p.is_file():
        raise HTTPException(status_code=404,
                            detail="Case file not generated yet - click 'AI case file' first")
    return FileResponse(p, media_type="text/markdown",
                        filename="apk-case-file-%s.md" % job_id)


# --------------------------------------------------------------------------
@app.exception_handler(404)
async def not_found(request: Request, exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    return templates.TemplateResponse(
        "error.html", {"request": request, "code": 404,
                       "message": getattr(exc, "detail", "Not found")},
        status_code=404,
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")))
