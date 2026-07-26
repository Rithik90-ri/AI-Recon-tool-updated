# AI Automated Recon Tool

A fully public recon dashboard for authorized security testing / pentest
education — no login required. Streams live progress over a WebSocket
while it runs:

- Subdomain enumeration (via certificate transparency logs — crt.sh)
- Common port scan (async TCP connect scan, ~22 common ports)
- Web technology fingerprinting (server header, CMS detection)
- Security header + cookie flag audit
- TLS certificate check
- AI-generated, risk-prioritized summary mapped to OWASP / MITRE ATT&CK
  (uses a free built-in heuristic engine; optionally upgrades to a real
  Claude-written narrative if you set an API key — see below)
- Light/dark theme toggle

It's open to anyone with the link. Abuse protection is handled by
per-IP rate limiting and a global concurrent-scan cap instead of a
login wall — see the Security notes section below.

> ⚠️ **Only scan domains and hosts you own or have explicit written
> permission to test.** Unauthorized scanning may be illegal. Since
> this deployment has no login, that responsibility falls on whoever
> uses it — the legal notice is shown directly in the UI.

## Project structure

```
recon-tool/
  backend/
    main.py          FastAPI app + WebSocket endpoint
    scanner.py         subdomain / port / tech / header / TLS scanning logic
    ai_summary.py       heuristic risk engine + optional Claude narrative
    ratelimit.py         per-IP rate limit + global concurrency cap
    requirements.txt
  frontend/
    index.html            dashboard
    style.css               light/dark theme + layout
    app.js                    scan logic, live log, risk gauge
    theme.js                   theme toggle, persisted in localStorage
  render.yaml              one-click Render deployment blueprint
```

The backend also serves the frontend as static files, so you only run
one process.

## 1. Prerequisites

- Python 3.10+
- pip

## 2. Setup in VS Code

1. Open the `recon-tool` folder in VS Code (`File > Open Folder...`).
2. Open a terminal in VS Code (`Ctrl+\`` / `Cmd+\``).
3. Create and activate a virtual environment:

   ```bash
   cd backend
   python3 -m venv venv
   source venv/bin/activate      # Windows: venv\Scripts\activate
   ```

4. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

5. (Optional) Enable the real AI narrative instead of the built-in
   heuristic-only summary:

   ```bash
   export ANTHROPIC_API_KEY=sk-ant-...
   ```

   If you skip this step, the tool still works fully — it just uses the
   built-in rule-based summary instead of an LLM-written one.

6. Run the server:

   ```bash
   uvicorn main:app --reload --port 8000
   ```

7. Open your browser at **http://127.0.0.1:8000** — no login, straight
   to the dashboard.

## 3. Using it

1. Type a domain you're authorized to test (e.g. one of your own
   projects) into the target field — no `http://`, just `example.com`.
2. Click **run recon**. Watch the live log stream each phase.
3. Result cards populate as each phase finishes; a risk-prioritized
   summary with a risk gauge appears at the bottom once the AI layer
   finishes.
4. Click **export json** to download the full report.
5. Toggle light/dark theme with the sun/moon icon, top right.

## 4. Deploying it live

### Push to GitHub

```bash
git init
git add .
git commit -m "Initial commit: AI recon tool"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/ai-recon-tool.git
git push -u origin main
```

### Deploy on Render (free tier, no card required)

1. render.com → sign up with GitHub.
2. **New +** → **Web Service** → connect your repo.
3. Render auto-detects `render.yaml` (including the `backend` root
   directory). If asked to fill fields manually instead:
   - **Root Directory:** `backend`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
4. (Optional) Add `ANTHROPIC_API_KEY` in Environment Variables for the
   LLM-written summary.
5. **Create Web Service.** First deploy takes a few minutes.
6. You get a live URL like `https://ai-recon-tool.onrender.com` — open
   it, no login screen, ready to use immediately.

Every `git push` to `main` auto-redeploys after this. Free tier sleeps
after 15 minutes idle — first request after that takes ~30-60s to wake up.

## 5. Security notes (read this before sharing the link widely)

Since there's no login, anyone with the URL can scan any domain they
type in. Two things limit the blast radius:

- **Per-IP rate limit** — default 3 scans per 15 minutes per visitor.
  Tune with `RATE_LIMIT_MAX_SCANS` / `RATE_LIMIT_WINDOW_SECONDS`.
- **Global concurrency cap** — default 3 scans running at once across
  *all* visitors combined, so a traffic burst can't overload a
  free-tier instance. Tune with `MAX_CONCURRENT_SCANS`.

These slow down abuse, they don't prevent it entirely — someone could
still point the scanner at a domain they don't own. If you want that
risk gone rather than just reduced, the previous version of this
project (with a login gate) is a better fit; ask if you want that
brought back — the toggle-based version can be restored without a
rewrite.

- The rate limiter is in-memory (per process) — fine for a single
  Render instance; swap for Redis if you ever scale to multiple.

## 6. Notes for your resume / project write-up

- The port scan list and timeout are intentionally conservative so a
  scan finishes in a few seconds — tune `COMMON_PORTS` and the
  `timeout` in `scanner.py` if you want a deeper sweep.
- The heuristic risk engine in `ai_summary.py` is a good place to add
  your own rules — that's the most "yours" part of the project for an
  interview or viva to dig into.
- The risk gauge in `app.js` (`buildRiskGauge`) is hand-drawn SVG —
  worth a mention if asked about frontend implementation choices.
- Consider adding: brute-force subdomain wordlist mode, PDF report
  export, and scan history backed by SQLite.
