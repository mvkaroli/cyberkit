"""
modules/extras.py
WHOIS lookup, IP information, and password strength checker.
Uses stdlib + free APIs (no API keys required).
"""

import socket
import re
import math
import requests
from datetime import datetime


# ══════════════════════════════════════════════════════════════════════════════
#  WHOIS Lookup
# ══════════════════════════════════════════════════════════════════════════════

WHOIS_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "io":  "whois.iana.org",
    "co":  "whois.iana.org",
    "uk":  "whois.nic.uk",
    "de":  "whois.denic.de",
    "in":  "whois.registry.in",
    "au":  "whois.auda.org.au",
    "ca":  "whois.cira.ca",
    "fr":  "whois.nic.fr",
    "jp":  "whois.jprs.jp",
    "br":  "whois.registro.br",
    "ru":  "whois.tcinet.ru",
    "nl":  "whois.domain-registry.nl",
    "eu":  "whois.eu",
    "info":"whois.afilias.net",
    "biz": "whois.biz",
    "mobi":"whois.dotmobiregistry.net",
    "name":"whois.nic.name",
    "app": "whois.nic.google",
    "dev": "whois.nic.google",
    "ai":  "whois.iana.org",
    "tech":"whois.nic.tech",
}

# Fields to extract from WHOIS raw text
WHOIS_FIELDS = {
    "registrar":       r"Registrar:\s*(.+)",
    "registrant_name": r"Registrant Name:\s*(.+)",
    "registrant_org":  r"Registrant Organization:\s*(.+)",
    "registrant_email":r"Registrant Email:\s*(.+)",
    "creation_date":   r"Creation Date:\s*(.+)",
    "expiry_date":     r"(?:Registry Expiry Date|Expir(?:ation|y) Date):\s*(.+)",
    "updated_date":    r"Updated Date:\s*(.+)",
    "name_servers":    r"Name Server:\s*(.+)",
    "status":          r"Domain Status:\s*(.+)",
    "dnssec":          r"DNSSEC:\s*(.+)",
}


def _raw_whois(domain: str, server: str, timeout: float = 8.0) -> str:
    """Send a WHOIS query to the given server over TCP port 43."""
    try:
        with socket.create_connection((server, 43), timeout=timeout) as s:
            s.sendall((domain + "\r\n").encode())
            chunks = []
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="ignore")
    except Exception as e:
        return f"ERROR: {e}"


def run_whois(domain: str) -> dict:
    """
    Perform a WHOIS lookup for the given domain.
    Extracts key fields from raw response.
    """
    domain = domain.strip().lower()
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    tld = domain.rsplit(".", 1)[-1]
    server = WHOIS_SERVERS.get(tld, "whois.iana.org")

    raw = _raw_whois(domain, server)

    if raw.startswith("ERROR:"):
        return {"error": raw}

    extracted = {"domain": domain, "raw": raw[:3000]}

    # ── Try to follow WHOIS referral ─────────────────────────────────────────
    referral = re.search(r"whois:\s*(\S+)", raw, re.IGNORECASE)
    if referral and referral.group(1) != server:
        raw2 = _raw_whois(domain, referral.group(1))
        if not raw2.startswith("ERROR:") and len(raw2) > len(raw):
            raw = raw2
            extracted["raw"] = raw[:3000]

    # ── Extract structured fields ─────────────────────────────────────────────
    ns_list = re.findall(r"Name Server:\s*(.+)", raw, re.IGNORECASE)
    extracted["name_servers"] = [ns.strip().lower() for ns in ns_list[:8]]

    status_list = re.findall(r"Domain Status:\s*(.+)", raw, re.IGNORECASE)
    extracted["statuses"] = [s.strip().split(" ")[0] for s in status_list[:6]]

    for field, pattern in WHOIS_FIELDS.items():
        if field in ("name_servers", "status"):
            continue
        m = re.search(pattern, raw, re.IGNORECASE)
        extracted[field] = m.group(1).strip() if m else ""

    return extracted


# ══════════════════════════════════════════════════════════════════════════════
#  IP Information
# ══════════════════════════════════════════════════════════════════════════════

def run_ip_info(target: str) -> dict:
    """
    Get geolocation + ISP info for an IP or domain.
    Uses ip-api.com (free, no API key, 45 req/min limit).
    """
    target = target.strip()
    # Resolve domain → IP
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as e:
        return {"error": f"Cannot resolve '{target}': {e}"}

    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,"
            f"regionName,city,zip,lat,lon,timezone,isp,org,as,query",
            timeout=8,
        )
        data = resp.json()
        if data.get("status") == "success":
            data.pop("status", None)
            data["queried_target"] = target
            data["resolved_ip"]    = ip
            return data
        else:
            return {"error": data.get("message", "Unknown error"), "ip": ip}
    except requests.RequestException as e:
        return {"error": str(e), "ip": ip}


# ══════════════════════════════════════════════════════════════════════════════
#  Password Strength Checker
# ══════════════════════════════════════════════════════════════════════════════

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "monkey", "1234567",
    "letmein", "trustno1", "dragon", "baseball", "iloveyou", "master", "sunshine",
    "ashley", "bailey", "passw0rd", "shadow", "123123", "654321", "superman",
    "qazwsx", "michael", "football", "password1", "welcome", "admin", "login",
    "hello", "charlie", "donald", "password123", "qwerty123", "iloveyou1",
    "1q2w3e4r", "test", "1234", "12345678", "111111", "1234567890", "000000",
}


def _entropy(password: str) -> float:
    """Calculate Shannon entropy of password."""
    if not password:
        return 0.0
    freq = {}
    for c in password:
        freq[c] = freq.get(c, 0) + 1
    n = len(password)
    return -sum((f/n) * math.log2(f/n) for f in freq.values())


def check_password_strength(password: str) -> dict:
    """
    Analyse password strength.
    Returns score (0-100), grade, and detailed feedback.
    """
    checks: list[dict] = []
    score  = 0

    # ── Length ────────────────────────────────────────────────────────────────
    length = len(password)
    if length >= 16:
        score += 25; checks.append({"check": "Length ≥ 16 chars", "pass": True,  "points": 25})
    elif length >= 12:
        score += 20; checks.append({"check": "Length ≥ 12 chars", "pass": True,  "points": 20})
    elif length >= 8:
        score += 10; checks.append({"check": "Length ≥ 8 chars",  "pass": True,  "points": 10})
    else:
        checks.append({"check": f"Length only {length} chars (min 8)", "pass": False, "points": 0})

    # ── Character variety ─────────────────────────────────────────────────────
    has_lower  = bool(re.search(r"[a-z]",       password))
    has_upper  = bool(re.search(r"[A-Z]",       password))
    has_digit  = bool(re.search(r"\d",          password))
    has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))

    if has_lower:  score += 10; checks.append({"check": "Lowercase letters",      "pass": True,  "points": 10})
    else:                        checks.append({"check": "Lowercase letters",      "pass": False, "points": 0})
    if has_upper:  score += 10; checks.append({"check": "Uppercase letters",      "pass": True,  "points": 10})
    else:                        checks.append({"check": "Uppercase letters",      "pass": False, "points": 0})
    if has_digit:  score += 10; checks.append({"check": "Numbers",                "pass": True,  "points": 10})
    else:                        checks.append({"check": "Numbers",                "pass": False, "points": 0})
    if has_symbol: score += 20; checks.append({"check": "Special characters (!@#$)", "pass": True, "points": 20})
    else:                        checks.append({"check": "Special characters (!@#$)", "pass": False, "points": 0})

    # ── Entropy ───────────────────────────────────────────────────────────────
    ent = _entropy(password)
    if ent >= 4.0:
        score += 15; checks.append({"check": "High entropy (varied chars)", "pass": True,  "points": 15})
    elif ent >= 3.0:
        score += 8;  checks.append({"check": "Moderate entropy",           "pass": True,  "points": 8})
    else:
        checks.append({"check": "Low entropy (repetitive pattern)", "pass": False, "points": 0})

    # ── Common password check ─────────────────────────────────────────────────
    if password.lower() in COMMON_PASSWORDS:
        score = max(0, score - 40)
        checks.append({"check": "NOT in common password list", "pass": False, "points": -40})
    else:
        score += 10; checks.append({"check": "Not a common password",       "pass": True,  "points": 10})

    # ── Pattern penalties ─────────────────────────────────────────────────────
    if re.search(r"(.)\1{2,}", password):          # 3+ repeated chars
        score = max(0, score - 10)
        checks.append({"check": "No repeated character sequences", "pass": False, "points": -10})
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|cde)", password.lower()):
        score = max(0, score - 10)
        checks.append({"check": "No sequential patterns (123, abc)", "pass": False, "points": -10})

    score = max(0, min(100, score))

    if score >= 80:   grade, label = "A", "Very Strong 🛡️"
    elif score >= 65: grade, label = "B", "Strong ✅"
    elif score >= 50: grade, label = "C", "Moderate ⚠️"
    elif score >= 30: grade, label = "D", "Weak ❌"
    else:             grade, label = "F", "Very Weak 💀"

    # ── Crack time estimate ───────────────────────────────────────────────────
    charset = 0
    if has_lower:  charset += 26
    if has_upper:  charset += 26
    if has_digit:  charset += 10
    if has_symbol: charset += 32
    charset = max(charset, 26)

    combos     = charset ** length
    rate_sec   = 1_000_000_000   # 1 billion guesses/sec (fast GPU)
    seconds    = combos / rate_sec

    if seconds < 1:            crack_time = "Instantly"
    elif seconds < 60:         crack_time = f"{seconds:.0f} seconds"
    elif seconds < 3600:       crack_time = f"{seconds/60:.0f} minutes"
    elif seconds < 86400:      crack_time = f"{seconds/3600:.0f} hours"
    elif seconds < 2_592_000:  crack_time = f"{seconds/86400:.0f} days"
    elif seconds < 31_536_000: crack_time = f"{seconds/2_592_000:.0f} months"
    elif seconds < 3.15e9:     crack_time = f"{seconds/31_536_000:.0f} years"
    else:                      crack_time = "Centuries+"

    return {
        "length":     length,
        "score":      score,
        "grade":      grade,
        "label":      label,
        "entropy":    round(ent, 2),
        "crack_time": crack_time,
        "checks":     checks,
        "has_lower":  has_lower,
        "has_upper":  has_upper,
        "has_digit":  has_digit,
        "has_symbol": has_symbol,
    }
