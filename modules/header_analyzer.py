"""
modules/header_analyzer.py
Fetches HTTP headers and analyses security posture.
"""

import requests
from urllib.parse import urlparse


# ── Security headers we check for ────────────────────────────────────────────
SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "description": "Prevents XSS and data injection by controlling allowed sources.",
        "severity": "HIGH",
    },
    "X-Frame-Options": {
        "description": "Prevents clickjacking by controlling iframe embedding.",
        "severity": "MEDIUM",
    },
    "Strict-Transport-Security": {
        "description": "Forces HTTPS connections (HSTS). Prevents downgrade attacks.",
        "severity": "HIGH",
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME-type sniffing attacks (should be 'nosniff').",
        "severity": "MEDIUM",
    },
    "Referrer-Policy": {
        "description": "Controls referrer information sent with requests.",
        "severity": "LOW",
    },
    "Permissions-Policy": {
        "description": "Controls browser feature access (camera, microphone, etc.).",
        "severity": "LOW",
    },
    "X-XSS-Protection": {
        "description": "Legacy XSS filter (mostly superseded by CSP).",
        "severity": "LOW",
    },
    "Cache-Control": {
        "description": "Controls caching behaviour for sensitive pages.",
        "severity": "LOW",
    },
    "Cross-Origin-Opener-Policy": {
        "description": "Isolates browsing context to prevent cross-origin attacks.",
        "severity": "MEDIUM",
    },
    "Cross-Origin-Resource-Policy": {
        "description": "Restricts which origins can load the resource.",
        "severity": "MEDIUM",
    },
}

# Info-leaking headers (presence is noteworthy)
INFO_HEADERS = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "X-Drupal-Cache", "X-Varnish", "Via",
    "X-Backend-Server", "X-Host", "X-Forwarded-Host",
]

# Cookie security flags
COOKIE_FLAGS = ["HttpOnly", "Secure", "SameSite"]


def analyse_cookies(headers: dict) -> list[dict]:
    """Parse Set-Cookie headers and check security flags."""
    results = []
    raw = headers.get("Set-Cookie", "")
    if not raw:
        return results

    for cookie_str in raw.split(", "):
        parts = [p.strip() for p in cookie_str.split(";")]
        if not parts:
            continue
        name = parts[0].split("=")[0].strip()
        flags = [p.lower() for p in parts[1:]]

        missing = []
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "secure" not in flags:
            missing.append("Secure")
        has_samesite = any("samesite" in f for f in flags)
        if not has_samesite:
            missing.append("SameSite")

        results.append({
            "name":    name,
            "raw":     cookie_str[:120],
            "missing": missing,
            "safe":    len(missing) == 0,
        })
    return results


def run_header_analysis(target_url: str, timeout: float = 8.0) -> dict:
    """
    Fetch HTTP headers for target_url and perform security analysis.

    Returns structured dict with present/missing security headers,
    info-leaking headers, and cookie analysis.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    try:
        resp = requests.get(
            target_url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (CyberKit Header Analyzer)"},
            verify=False,  # allow self-signed certs
        )
    except requests.exceptions.SSLError:
        try:
            resp = requests.get(target_url.replace("https://", "http://"),
                                timeout=timeout, allow_redirects=True,
                                headers={"User-Agent": "Mozilla/5.0 (CyberKit)"})
        except requests.RequestException as e:
            return {"error": str(e)}
    except requests.RequestException as e:
        return {"error": str(e)}

    headers_ci = {k.lower(): v for k, v in resp.headers.items()}
    original   = dict(resp.headers)

    # ── Security header analysis ──────────────────────────────────────────────
    present_sec  = []
    missing_sec  = []
    score_deduct = 0

    for header, meta in SECURITY_HEADERS.items():
        value = resp.headers.get(header, "")
        if value:
            present_sec.append({
                "header":      header,
                "value":       value[:200],
                "description": meta["description"],
                "severity":    meta["severity"],
                "status":      "present",
            })
        else:
            missing_sec.append({
                "header":      header,
                "description": meta["description"],
                "severity":    meta["severity"],
                "status":      "missing",
            })
            score_deduct += {"HIGH": 20, "MEDIUM": 10, "LOW": 5}[meta["severity"]]

    # ── Info-leaking headers ──────────────────────────────────────────────────
    info_leaks = []
    for h in INFO_HEADERS:
        v = resp.headers.get(h, "")
        if v:
            info_leaks.append({"header": h, "value": v})

    # ── Cookies ───────────────────────────────────────────────────────────────
    cookies = analyse_cookies(resp.headers)

    # ── Security score (0-100) ────────────────────────────────────────────────
    sec_score = max(0, 100 - score_deduct)
    if sec_score >= 80:
        grade = "A"
    elif sec_score >= 60:
        grade = "B"
    elif sec_score >= 40:
        grade = "C"
    elif sec_score >= 20:
        grade = "D"
    else:
        grade = "F"

    return {
        "url":          target_url,
        "final_url":    resp.url,
        "status_code":  resp.status_code,
        "server":       resp.headers.get("Server", "Not disclosed"),
        "all_headers":  [{k: v} for k, v in original.items()],
        "present_security": present_sec,
        "missing_security": missing_sec,
        "info_leaks":   info_leaks,
        "cookies":      cookies,
        "sec_score":    sec_score,
        "grade":        grade,
        "missing_count": len(missing_sec),
        "present_count": len(present_sec),
    }
