# Deploying on Render (step-by-step)

The repo contains a `render.yaml` Blueprint and a Dockerfile, so deployment is
mostly clicking through Render's UI. Budget ~10 minutes for setup and ~5-10
minutes for the first image build.

## 1. What you need

- GitHub repo: `newsetupbyunknown/apk-analyzer` (already pushed)
- A Render account: https://render.com -> **Sign in with GitHub**

## 2. Deploy (Blueprint - easiest)

1. Open https://dashboard.render.com
2. **New +** -> **Blueprint**
3. If asked, authorize Render to access your GitHub repos and select
   `newsetupbyunknown/apk-analyzer`
4. Render reads `render.yaml` (web service on the free plan + env vars + health check)
5. Click **Apply** / **Create Resources** (on newer UIs: **Deploy Blueprint**)
6. First build downloads jadx + apktool + Android build-tools: wait ~5-10 min
7. Open your service URL (e.g. `https://apk-analyzer.onrender.com`)

## 3. Deploy (manual - alternative)

1. Dashboard -> **New +** -> **Web Service**
2. Connect the repo, branch `main`
3. Runtime: **Docker** (auto-detected from Dockerfile)
4. Instance type: **Starter** recommended (paid) - jadx needs RAM; the Free
   instance (512 MB) only handles small test APKs and sleeps after 15 min idle
5. Advanced -> Health check path: `/healthz`
6. Environment variables (optional, defaults are already sane):

   | Key | Value | Purpose |
   |---|---|---|
   | `JAVA_MAX_HEAP` | `1024m` | JVM heap for jadx/apktool |
   | `MAX_UPLOAD_MB` | `300` | upload limit |
   | `TOOL_TIMEOUT_MIN` | `30` | per-tool timeout |
   | `RETENTION_HOURS` | `24` | report retention |
   | `DATA_DIR` | `/data` | set this if you attach a Disk |

7. (Optional) Advanced -> Disks -> add disk mounted at `/data` so reports survive
   redeploys (paid plans only)
8. **Create Web Service**

## 4. Verify

1. Open the service URL - the dark upload page should load
2. Upload any small APK (your own build or a small F-Droid app)
3. You are redirected to a progress page; when it finishes, the full report opens
4. Check `/healthz` returns `{"status":"ok"}`

## 5. Updating

Push to `main` -> Render auto-rebuilds and redeploys (autoDeploy is on in the
blueprint). Reports persist only if you attached a Disk.

## 6. Troubleshooting

| Symptom | Fix |
|---|---|
| Scan fails / job dies mid-way | RAM limit hit. Use Starter+ plan or lower `JAVA_MAX_HEAP` |
| `jadx did not produce usable sources` | APK is packed or huge; check the tool log in the report; try a bigger instance |
| Upload 413 | File larger than `MAX_UPLOAD_MB` (or platform body limit) - try a smaller file |
| Cold start slow (free plan) | Free instances sleep after 15 min idle; first request wakes them (~30-60s) |
| Reports vanish after redeploy | Ephemeral filesystem - attach a Disk at `/data` and set `DATA_DIR=/data` |

## 7. Local development (no Render)

```bash
docker build -t apk-analyzer .
docker run --rm -p 8000:8000 -e PORT=8000 -v "$PWD/data:/data" apk-analyzer
# http://localhost:8000
```

Or without Docker: install Python 3.11+, JDK 17, `aapt`, `apksigner`, then
`pip3 install -r requirements.txt` and download jadx + apktool manually onto PATH.

## 8. Future: VPS migration

The same container runs on any VPS with Docker:

```bash
git clone https://github.com/newsetupbyunknown/apk-analyzer && cd apk-analyzer
docker build -t apk-analyzer .
docker run -d --name apk-analyzer -p 443:10000 -e PORT=10000 \
  -v /srv/apk-data:/data --restart unless-stopped apk-analyzer
```

Put nginx/Caddy in front for TLS if needed. No code changes required.
