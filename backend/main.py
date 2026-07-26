"""
main.py
FastAPI backend for the AI Automated Recon Tool.

Run with:
    uvicorn main:app --reload --port 8000

Endpoints:
    GET  /api/health
    WS   /ws/scan            -> live-streamed recon scan

This app is fully public — no login required. It's still protected from
abuse by per-IP rate limiting and a global concurrent-scan cap (see
ratelimit.py), which are tunable via environment variables.

Legal notice: this tool is for authorized security testing / education only.
Only scan domains and hosts you own or have explicit permission to test.
"""

import asyncio
import os
import re
from urllib.parse import urlparse

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import scanner
import ai_summary
import ratelimit

app = FastAPI(title="AI Automated Recon Tool")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def normalize_domain(raw: str) -> str | None:
    raw = raw.strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        raw = urlparse(raw).netloc
    raw = raw.split("/")[0].split(":")[0]
    if DOMAIN_RE.match(raw):
        return raw
    return None


@app.get("/api/health")
def health():
    return {"status": "ok"}


async def send(ws: WebSocket, phase: str, status: str, data=None, message: str = ""):
    await ws.send_json({"phase": phase, "status": status, "data": data, "message": message})


@app.websocket("/ws/scan")
async def ws_scan(ws: WebSocket):
    await ws.accept()

    client_ip = ws.client.host if ws.client else "unknown"
    allowed, retry_in = ratelimit.check_and_record(client_ip)
    if not allowed:
        await ws.close(code=4429, reason=f"rate limit exceeded, retry in {retry_in}s")
        return

    if not ratelimit.try_acquire_slot():
        await ws.close(code=4503, reason="server is busy with other scans, try again shortly")
        return

    try:
        raw = await ws.receive_text()
        domain = normalize_domain(raw)

        if not domain:
            await send(ws, "error", "failed", message="Invalid domain. Enter something like example.com")
            await ws.close()
            return

        await send(ws, "start", "running", message=f"Starting recon on {domain}")
        recon = {}

        # --- Subdomains ---
        await send(ws, "subdomains", "running", message="Querying certificate transparency logs...")
        subdomains = await asyncio.to_thread(scanner.get_subdomains, domain)
        recon["subdomains"] = subdomains
        await send(ws, "subdomains", "done", data=subdomains,
                    message=f"Found {len(subdomains)} subdomain(s)")

        # --- Ports ---
        await send(ws, "ports", "running", message=f"Scanning {len(scanner.COMMON_PORTS)} common ports...")
        ports = await scanner.scan_ports(domain)
        recon["ports"] = ports
        await send(ws, "ports", "done", data=ports, message=f"{len(ports)} open port(s) found")

        # --- Tech fingerprint ---
        await send(ws, "tech", "running", message="Fingerprinting web technology...")
        tech = await asyncio.to_thread(scanner.fingerprint_tech, f"https://{domain}")
        recon["tech"] = tech
        await send(ws, "tech", "done", data=tech, message="Fingerprinting complete")

        # --- Security headers ---
        await send(ws, "headers", "running", message="Auditing HTTP security headers...")
        headers = await asyncio.to_thread(scanner.check_security_headers, f"https://{domain}")
        recon["headers"] = headers
        await send(ws, "headers", "done", data=headers, message="Header audit complete")

        # --- TLS ---
        await send(ws, "tls", "running", message="Checking TLS certificate...")
        tls = await asyncio.to_thread(scanner.check_tls, domain)
        recon["tls"] = tls
        await send(ws, "tls", "done", data=tls, message="TLS check complete")

        # --- AI summary ---
        await send(ws, "ai_summary", "running", message="Generating risk-prioritized summary...")
        summary = await asyncio.to_thread(ai_summary.generate_summary, domain, recon)
        await send(ws, "ai_summary", "done", data=summary, message="Summary ready")

        await send(ws, "complete", "done", data={"recon": recon, "summary": summary}, message="Recon complete")

    except WebSocketDisconnect:
        return
    except Exception as e:
        try:
            await send(ws, "error", "failed", message=str(e))
        except Exception:
            pass
    finally:
        ratelimit.release_slot()
        try:
            await ws.close()
        except Exception:
            pass


# Serve the frontend (static files) if present, so the whole app can run
# from a single process: `uvicorn main:app`.
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")
if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
