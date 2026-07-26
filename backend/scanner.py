"""
scanner.py
Core reconnaissance functions: subdomain enumeration, port scanning,
technology fingerprinting, and security header auditing.

IMPORTANT: Only run this against domains/hosts you own or are explicitly
authorized to test. Unauthorized scanning may be illegal in your jurisdiction.
"""

import asyncio
import socket
import ssl
import re
from datetime import datetime, timezone

import requests

# ---------------------------------------------------------------------------
# Common ports worth checking for a quick recon sweep. Kept intentionally
# small so a scan finishes in a few seconds instead of minutes.
# ---------------------------------------------------------------------------
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
]

CMS_SIGNATURES = {
    "wp-content": "WordPress",
    "wp-includes": "WordPress",
    "/sites/default/files": "Drupal",
    "Joomla!": "Joomla",
    "cdn.shopify.com": "Shopify",
    "wixstatic.com": "Wix",
    "squarespace.com": "Squarespace",
    "csrfmiddlewaretoken": "Django",
    "laravel_session": "Laravel",
    "__NEXT_DATA__": "Next.js",
    "react-root": "React",
}


def _now():
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Subdomain enumeration via certificate transparency logs (crt.sh)
# ---------------------------------------------------------------------------
def get_subdomains(domain: str, timeout: int = 15) -> list[str]:
    """Query crt.sh (Certificate Transparency logs) for known subdomains.
    No brute-forcing / no traffic sent to the target itself.
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "recon-tool/1.0"})
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return []

    names = set()
    for entry in data:
        value = entry.get("name_value", "")
        for line in value.split("\n"):
            line = line.strip().lower()
            if line.startswith("*."):
                line = line[2:]
            if line.endswith(domain) and line != domain:
                names.add(line)
    return sorted(names)


# ---------------------------------------------------------------------------
# Async TCP connect scan across a curated port list
# ---------------------------------------------------------------------------
async def _check_port(host: str, port: int, timeout: float = 1.5):
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port, True
    except Exception:
        return port, False


async def scan_ports(host: str, ports: dict[int, str] = None) -> list[dict]:
    ports = ports or COMMON_PORTS
    try:
        resolved = socket.gethostbyname(host)
    except Exception:
        return []

    tasks = [_check_port(resolved, p) for p in ports]
    results = await asyncio.gather(*tasks)

    open_ports = []
    for port, is_open in results:
        if is_open:
            open_ports.append({"port": port, "service": ports.get(port, "unknown")})
    return sorted(open_ports, key=lambda x: x["port"])


# ---------------------------------------------------------------------------
# Technology fingerprinting from HTTP response
# ---------------------------------------------------------------------------
def fingerprint_tech(url: str, timeout: int = 8) -> dict:
    result = {
        "server": None,
        "powered_by": None,
        "technologies": [],
        "status_code": None,
        "final_url": None,
        "error": None,
    }
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "recon-tool/1.0"}, allow_redirects=True)
        result["status_code"] = resp.status_code
        result["final_url"] = resp.url
        result["server"] = resp.headers.get("Server")
        result["powered_by"] = resp.headers.get("X-Powered-By")

        body = resp.text[:200_000]  # cap to avoid huge payloads
        techs = set()
        for signature, tech in CMS_SIGNATURES.items():
            if signature.lower() in body.lower():
                techs.add(tech)
        result["technologies"] = sorted(techs)
    except Exception as e:
        result["error"] = str(e)
    return result


# ---------------------------------------------------------------------------
# Security header audit
# ---------------------------------------------------------------------------
def check_security_headers(url: str, timeout: int = 8) -> dict:
    result = {"present": [], "missing": [], "cookies_flags": [], "error": None}
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "recon-tool/1.0"}, allow_redirects=True)
        for header in SECURITY_HEADERS:
            if header in resp.headers:
                result["present"].append(header)
            else:
                result["missing"].append(header)

        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie:
            flags = []
            if "secure" not in set_cookie.lower():
                flags.append("Missing Secure flag")
            if "httponly" not in set_cookie.lower():
                flags.append("Missing HttpOnly flag")
            if "samesite" not in set_cookie.lower():
                flags.append("Missing SameSite flag")
            result["cookies_flags"] = flags
    except Exception as e:
        result["error"] = str(e)
    return result


# ---------------------------------------------------------------------------
# TLS certificate quick check (expiry, issuer)
# ---------------------------------------------------------------------------
def check_tls(host: str, port: int = 443, timeout: int = 6) -> dict:
    result = {"valid": False, "issuer": None, "not_after": None, "error": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                result["valid"] = True
                result["issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                result["not_after"] = cert.get("notAfter")
    except Exception as e:
        result["error"] = str(e)
    return result
