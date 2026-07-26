"""
ai_summary.py
Turns raw recon findings into a prioritized, risk-rated summary.

Two layers:
1. Deterministic heuristic engine (always runs, free, offline) — assigns a
   risk level to each finding and tags it against OWASP / MITRE ATT&CK.
2. Optional LLM narrative layer — if ANTHROPIC_API_KEY is set in the
   environment, asks Claude to write a short plain-English executive
   summary and suggested next steps on top of the heuristic findings.
   If no key is set, or the call fails, the tool silently falls back
   to a template-based summary so the app still works end-to-end.
"""

import os
import json

RISKY_PORTS = {
    21: ("FTP exposed", "high", "T1071 - Application Layer Protocol"),
    23: ("Telnet exposed (unencrypted)", "high", "T1040 - Network Sniffing"),
    445: ("SMB exposed", "high", "T1021.002 - SMB/Windows Admin Shares"),
    3389: ("RDP exposed", "high", "T1021.001 - Remote Desktop Protocol"),
    3306: ("MySQL exposed publicly", "medium", "T1190 - Exploit Public-Facing Application"),
    5432: ("PostgreSQL exposed publicly", "medium", "T1190 - Exploit Public-Facing Application"),
    5900: ("VNC exposed", "high", "T1021.005 - VNC"),
    6379: ("Redis exposed (often unauthenticated)", "high", "T1190 - Exploit Public-Facing Application"),
    9200: ("Elasticsearch exposed", "high", "T1190 - Exploit Public-Facing Application"),
    27017: ("MongoDB exposed", "high", "T1190 - Exploit Public-Facing Application"),
}

INTERESTING_SUBDOMAIN_KEYWORDS = [
    "dev", "staging", "test", "qa", "uat", "internal", "admin", "vpn",
    "jenkins", "gitlab", "git", "backup", "old", "beta", "demo", "api-dev",
]


def _heuristic_findings(recon: dict) -> list[dict]:
    findings = []

    # --- Open / risky ports ---
    for p in recon.get("ports", []):
        port = p["port"]
        if port in RISKY_PORTS:
            label, risk, mitre = RISKY_PORTS[port]
            findings.append({
                "category": "Network Exposure",
                "title": f"Port {port} ({p['service']}) — {label}",
                "risk": risk,
                "framework": mitre,
                "recommendation": f"Restrict access to port {port} to trusted IPs or a VPN; disable if unused.",
            })

    # --- Interesting / risky subdomains ---
    for sub in recon.get("subdomains", []):
        lowered = sub.lower()
        if any(kw in lowered for kw in INTERESTING_SUBDOMAIN_KEYWORDS):
            findings.append({
                "category": "Attack Surface",
                "title": f"Potentially sensitive subdomain: {sub}",
                "risk": "medium",
                "framework": "OWASP A05:2021 - Security Misconfiguration",
                "recommendation": "Verify this environment is not publicly accessible or is properly authenticated; staging/admin hosts are common initial-access targets.",
            })

    # --- Missing security headers ---
    headers = recon.get("headers", {})
    for missing in headers.get("missing", []):
        severity = "medium" if missing in ("Content-Security-Policy", "Strict-Transport-Security") else "low"
        findings.append({
            "category": "HTTP Hardening",
            "title": f"Missing header: {missing}",
            "risk": severity,
            "framework": "OWASP A05:2021 - Security Misconfiguration",
            "recommendation": f"Add the {missing} header to reduce exposure to common client-side attacks.",
        })

    for flag in headers.get("cookies_flags", []):
        findings.append({
            "category": "Session Security",
            "title": f"Cookie issue: {flag}",
            "risk": "medium",
            "framework": "OWASP A05:2021 - Security Misconfiguration",
            "recommendation": "Set Secure, HttpOnly, and SameSite attributes on session cookies.",
        })

    # --- Tech fingerprint flags ---
    tech = recon.get("tech", {})
    if tech.get("server"):
        findings.append({
            "category": "Information Disclosure",
            "title": f"Server header reveals: {tech['server']}",
            "risk": "low",
            "framework": "OWASP A05:2021 - Security Misconfiguration",
            "recommendation": "Suppress or generalize the Server header to avoid revealing exact software/version.",
        })
    if tech.get("powered_by"):
        findings.append({
            "category": "Information Disclosure",
            "title": f"X-Powered-By reveals: {tech['powered_by']}",
            "risk": "low",
            "framework": "OWASP A05:2021 - Security Misconfiguration",
            "recommendation": "Remove the X-Powered-By header from responses.",
        })

    # --- TLS ---
    tls = recon.get("tls", {})
    if tls and not tls.get("valid") and not tls.get("error", "").startswith(""):
        pass  # handled implicitly; kept for clarity/extension

    # Sort: high -> medium -> low
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: order.get(f["risk"], 3))
    return findings


def _risk_counts(findings: list[dict]) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["risk"]] = counts.get(f["risk"], 0) + 1
    return counts


def _template_narrative(domain: str, findings: list[dict], counts: dict) -> str:
    if not findings:
        return (
            f"No significant issues were flagged by the heuristic engine for {domain}. "
            f"This does not mean the target is fully secure — it means this quick recon "
            f"pass found no obvious low-hanging fruit. Consider deeper manual testing."
        )
    top = findings[0]
    return (
        f"Recon on {domain} surfaced {len(findings)} finding(s): "
        f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low risk. "
        f"The highest priority item is '{top['title']}'. "
        f"Start remediation there, then work down the risk-sorted list below."
    )


def _llm_narrative(domain: str, findings: list[dict]) -> str | None:
    """Optional: call Claude for a natural-language summary. Returns None
    if no API key is configured or the call fails, so callers can fall
    back to the template narrative."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return None
    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)
        prompt = (
            "You are assisting a student writing a pentest recon report. "
            "Given this JSON list of findings, write a concise 3-5 sentence "
            "executive summary in plain English, prioritizing the most severe "
            "issues first. Do not invent findings not in the data.\n\n"
            f"Domain: {domain}\nFindings: {json.dumps(findings)}"
        )
        resp = client.messages.create(
            model="claude-sonnet-4-6",
            max_tokens=400,
            messages=[{"role": "user", "content": prompt}],
        )
        text_parts = [b.text for b in resp.content if getattr(b, "type", "") == "text"]
        return "\n".join(text_parts).strip() or None
    except Exception:
        return None


def generate_summary(domain: str, recon: dict) -> dict:
    findings = _heuristic_findings(recon)
    counts = _risk_counts(findings)
    narrative = _llm_narrative(domain, findings) or _template_narrative(domain, findings, counts)

    return {
        "domain": domain,
        "narrative": narrative,
        "risk_counts": counts,
        "findings": findings,
        "ai_powered": bool(os.environ.get("ANTHROPIC_API_KEY")),
    }
