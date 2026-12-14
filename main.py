"""
main.py - FastAPI application for the APK Security Analyzer.

Flow:
  POST /analyze            upload -> background job
  GET  /analysis/{id}      progress page (polls /api/analysis/{id})
  GET  /report/{id}        full HTML report
  GET  /api/report/{id}    JSON report
  GET  /history            recent scans
"""

import json
import os
import shutil
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

import decompiler
from scanner import analyze as scan_analyze

APP_VERSION = "1.0.0"

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", "/tmp/apk-analyzer"))
WORK_DIR = DATA_DIR / "work"
REPORT_DIR = DATA_DIR / "reports"
for _d in (WORK_DIR, REPORT_DIR):
    _d.mkdir(parents=True, exist_ok=True)

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "300"))
MAX_UPLOAD_BYTES = MAX_UPLOAD_MB * 1024 * 1024
ALLOWED_SUFFIX = {".apk", ".apks", ".xapk", ".apkm", ".zip"}
RETENTION_HOURS = float(os.environ.get("RETENTION_HOURS", "24"))
MAX_CONCURRENT_SCANS = int(os.environ.get("MAX_CONCURRENT_SCANS", "1"))

app = FastAPI(title="APK Security Analyzer", docs_url=None, redoc_url=None)
templates = Jinja2Templates(directory=str(BASE / "templates"))
templates.env.filters["hsize"] = decompiler.human_size
app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")

JOBS = {}
JOBS_LOCK = threading.Lock()
EXECUTOR = ThreadPoolExecutor(max_workers=max(1, MAX_CONCURRENT_SCANS))


def _now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# job runner
# --------------------------------------------------------------------------
def run_job(job_id, apk_path, original_name):
    job = JOBS.get(job_id)
    if job is None:
        return
    workdir = WORK_DIR / job_id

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
        pipeline = decompiler.DecompilerPipeline(apk_path, workdir, cb)
        result = pipeline.run()
        cb(97, "Compiling report...")
        report = scan_analyze(result, cb)
        report["meta"]["job_id"] = job_id
        report["meta"]["duration_sec"] = round(time.time() - t0, 1)
        report["meta"]["scanned_at"] = _now_iso()
        out = REPORT_DIR / ("%s.json" % job_id)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False)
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
        except Exception:
            pass


threading.Thread(target=janitor, daemon=True).start()


# --------------------------------------------------------------------------
# routes
# --------------------------------------------------------------------------
@app.get("/healthz")
def health():
    return {"status": "ok", "version": APP_VERSION,
            "jobs_active": sum(1 for j in JOBS.values() if j.get("status") == "running")}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        "index.html",
        {"request": request, "max_upload_mb": MAX_UPLOAD_MB,
         "allowed": " ".join(sorted(ALLOWED_SUFFIX)), "version": APP_VERSION,
         "retention_hours": int(RETENTION_HOURS)},
    )


@app.post("/analyze")
async def analyze_upload(file: UploadFile = File(...)):
    name = Path(file.filename or "").name
    suffix = Path(name).suffix.lower()
    if suffix not in ALLOWED_SUFFIX:
        raise HTTPException(status_code=400,
                            detail="Unsupported file type. Upload .apk, .apks, .xapk, .apkm or .zip")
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

    job = {
        "id": job_id,
        "filename": name,
        "size": size,
        "status": "queued",
        "stage": "Queued",
        "pct": 0,
        "error": None,
        "log": [],
        "created": _now_iso(),
        "finished": None,
    }
    with JOBS_LOCK:
        JOBS[job_id] = job
    EXECUTOR.submit(run_job, job_id, str(apk_path), name)
    return {"id": job_id, "redirect": "/analysis/%s" % job_id}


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
                        "version": APP_VERSION}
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


@app.get("/history", response_class=HTMLResponse)
def history(request: Request):
    items = []
    for path in sorted(REPORT_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]:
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
            })
        except Exception:
            continue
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
