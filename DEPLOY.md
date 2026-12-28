# Deploying MuhaiminX to a Free Public Link

The entire platform (**Backend API + Web Dashboard `/` + Mobile CFO PWA `/mobile/` + OpenAPI `/docs`**) uses relative URLs, so it runs on **one single public HTTPS link** with zero CORS or frontend build configuration.

> **Recommended:** **Render** or **Railway** (long-running container keeps real-time SSE anomaly streams and SQLite hash-chain state alive continuously).  
> **Alternative:** **Vercel** works for testing, but serverless functions use ephemeral `/tmp` storage and close long-lived SSE streams.

---

## Option 1: Render (Free, One-Click Blueprint — Recommended)

### Step 1 — Push this repo to GitHub
```bash
cd /home/user/Downloads/MuhaiminX
git init
git add .
git commit -m "Initial MuhaiminX deployment"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/MuhaiminX.git
git push -u origin main
```

### Step 2 — Deploy on Render
1. Go to **https://dashboard.render.com** and sign in with GitHub.
2. Click **New + → Blueprint** (or **Web Service**).
3. Select your `MuhaiminX` repository.
4. Render automatically detects **`render.yaml`** (uses root `Dockerfile`, `plan: free`, `/health` check, and auto-generates `MUHAIMINX_SIGNING_SECRET`, `MUHAIMINX_CFO_SECRET`, and `MUHAIMINX_JWT_SECRET`).
5. Click **Apply** and wait ~2–3 minutes for the Docker build.

### Step 3 — Open Your Public Links
Replace `<your-app>` with the URL Render displays:
- **Web Dashboard (Part 2):** `https://<your-app>.onrender.com/`
- **Mobile CFO App (Part 5):** `https://<your-app>.onrender.com/mobile/`
- **API Docs (Part 3):** `https://<your-app>.onrender.com/docs`
- **Health Check:** `https://<your-app>.onrender.com/health`
- **Prometheus Metrics:** `https://<your-app>.onrender.com/metrics`

> **Note:** On Render Free tier, the container sleeps after 15 minutes of inactivity and wakes in ~30 seconds on the next visit. Ephemeral disk resets on redeploy (5 demo invoices auto-seed cleanly on boot). For permanent storage, attach a Render Disk or PostgreSQL DB.

---

## Option 2: Railway (Dockerfile Auto-Deploy)

1. Push the repository to GitHub (same as Option 1, Step 1).
2. Go to **https://railway.app** → **New Project → Deploy from GitHub repo** → choose `MuhaiminX`.
3. Railway automatically reads **`railway.json`** and builds the root **`Dockerfile`**.
4. Open **Settings → Variables** and add (optional, strong random values):
   - `MUHAIMINX_SIGNING_SECRET`
   - `MUHAIMINX_CFO_SECRET`
   - `MUHAIMINX_JWT_SECRET`
5. Open **Settings → Networking → Generate Domain** to get your public HTTPS link (`https://<service>.up.railway.app`).

---

## Option 3: Vercel (Serverless CLI or GitHub)

Vercel CLI is already installed on this machine, so you can deploy directly after logging in:

```bash
cd /home/user/Downloads/MuhaiminX
vercel login
vercel --prod
```

Vercel automatically uses **`vercel.json`** + **`api/index.py`**, routing all paths (`/`, `/mobile/`, `/docs`, `/invoice/upload`, `/agent/analyze`, etc.) to FastAPI with writable `/tmp` storage.

*(Caveat: On Vercel Serverless, SSE `/notifications/stream` times out periodically and `/tmp` resets on cold starts. Use Render or Railway for persistent real-time demos.)*

---

## Demo Login Accounts (MFA Enabled)

The MFA code is displayed in the login screen during evaluation/demo:
- **CFO:** `cfo@muhaiminx.io` / `CfoPass!2026`
- **Finance:** `finance@muhaiminx.io` / `FinPass!2026`
- **Compliance:** `compliance@muhaiminx.io` / `CmpPass!2026`
- **Admin:** `admin@muhaiminx.io` / `AdmPass!2026`
