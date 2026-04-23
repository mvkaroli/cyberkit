"""
modules/tech_detector.py
Detects web technologies from HTTP headers + HTML content pattern matching.
"""

import re
import requests
from bs4 import BeautifulSoup


# ── Detection signatures ──────────────────────────────────────────────────────
# Each entry: { "category": ..., "name": ..., "source": header|html|both,
#               "header_field": ..., "pattern": regex_or_str }

SIGNATURES = [
    # ── Web Servers ────────────────────────────────────────────────────────────
    {"cat": "Web Server",   "name": "Apache",           "src": "header", "field": "Server",        "pat": r"Apache"},
    {"cat": "Web Server",   "name": "Nginx",            "src": "header", "field": "Server",        "pat": r"nginx"},
    {"cat": "Web Server",   "name": "Microsoft IIS",    "src": "header", "field": "Server",        "pat": r"IIS"},
    {"cat": "Web Server",   "name": "LiteSpeed",        "src": "header", "field": "Server",        "pat": r"LiteSpeed"},
    {"cat": "Web Server",   "name": "Caddy",            "src": "header", "field": "Server",        "pat": r"Caddy"},
    {"cat": "Web Server",   "name": "OpenResty",        "src": "header", "field": "Server",        "pat": r"openresty"},
    {"cat": "Web Server",   "name": "Cloudflare",       "src": "header", "field": "Server",        "pat": r"cloudflare"},
    {"cat": "Web Server",   "name": "Gunicorn",         "src": "header", "field": "Server",        "pat": r"gunicorn"},
    {"cat": "Web Server",   "name": "Uvicorn",          "src": "header", "field": "Server",        "pat": r"uvicorn"},

    # ── Backend Languages ──────────────────────────────────────────────────────
    {"cat": "Backend",      "name": "PHP",              "src": "header", "field": "X-Powered-By",  "pat": r"PHP"},
    {"cat": "Backend",      "name": "PHP",              "src": "html",   "field": None,            "pat": r"\.php"},
    {"cat": "Backend",      "name": "ASP.NET",          "src": "header", "field": "X-Powered-By",  "pat": r"ASP\.NET"},
    {"cat": "Backend",      "name": "ASP.NET",          "src": "header", "field": "X-AspNet-Version", "pat": r".+"},
    {"cat": "Backend",      "name": "Node.js",          "src": "header", "field": "X-Powered-By",  "pat": r"Express"},
    {"cat": "Backend",      "name": "Ruby on Rails",    "src": "header", "field": "X-Runtime",     "pat": r"\d+\.\d+"},
    {"cat": "Backend",      "name": "Python/Django",    "src": "header", "field": "X-Frame-Options","pat": r"SAMEORIGIN"},
    {"cat": "Backend",      "name": "Python/Flask",     "src": "header", "field": "Server",        "pat": r"Werkzeug"},
    {"cat": "Backend",      "name": "Java",             "src": "header", "field": "X-Powered-By",  "pat": r"JSP|Servlet|Tomcat|JBoss|WildFly"},
    {"cat": "Backend",      "name": "ColdFusion",       "src": "header", "field": "X-Powered-By",  "pat": r"ColdFusion"},
    {"cat": "Backend",      "name": "Go",               "src": "header", "field": "Server",        "pat": r"Go-http-client|Go/"},

    # ── CMS ────────────────────────────────────────────────────────────────────
    {"cat": "CMS",          "name": "WordPress",        "src": "html",   "field": None,            "pat": r"/wp-content/|/wp-includes/|wp-json"},
    {"cat": "CMS",          "name": "WordPress",        "src": "header", "field": "X-Pingback",    "pat": r".+"},
    {"cat": "CMS",          "name": "Joomla",           "src": "html",   "field": None,            "pat": r"/components/com_|Joomla!"},
    {"cat": "CMS",          "name": "Drupal",           "src": "header", "field": "X-Drupal-Cache","pat": r".+"},
    {"cat": "CMS",          "name": "Drupal",           "src": "html",   "field": None,            "pat": r"Drupal"},
    {"cat": "CMS",          "name": "Shopify",          "src": "header", "field": "X-ShopId",      "pat": r".+"},
    {"cat": "CMS",          "name": "Shopify",          "src": "html",   "field": None,            "pat": r"cdn\.shopify\.com"},
    {"cat": "CMS",          "name": "Wix",              "src": "html",   "field": None,            "pat": r"static\.wixstatic\.com"},
    {"cat": "CMS",          "name": "Squarespace",      "src": "html",   "field": None,            "pat": r"squarespace\.com"},
    {"cat": "CMS",          "name": "Ghost",            "src": "html",   "field": None,            "pat": r"ghost\.io|Ghost \d"},
    {"cat": "CMS",          "name": "Webflow",          "src": "html",   "field": None,            "pat": r"webflow\.com"},
    {"cat": "CMS",          "name": "Magento",          "src": "html",   "field": None,            "pat": r"Mage\.Cookies|\/skin\/frontend\/"},

    # ── JavaScript Frameworks ─────────────────────────────────────────────────
    {"cat": "JS Framework", "name": "React",            "src": "html",   "field": None,            "pat": r"react(?:\.min)?\.js|_react|__REACT"},
    {"cat": "JS Framework", "name": "Vue.js",           "src": "html",   "field": None,            "pat": r"vue(?:\.min)?\.js|__vue_"},
    {"cat": "JS Framework", "name": "Angular",          "src": "html",   "field": None,            "pat": r"angular(?:\.min)?\.js|ng-version"},
    {"cat": "JS Framework", "name": "Next.js",          "src": "html",   "field": None,            "pat": r"/_next/static/|__NEXT_DATA__"},
    {"cat": "JS Framework", "name": "Nuxt.js",          "src": "html",   "field": None,            "pat": r"__NUXT__|/_nuxt/"},
    {"cat": "JS Framework", "name": "jQuery",           "src": "html",   "field": None,            "pat": r"jquery(?:\.min)?\.js"},
    {"cat": "JS Framework", "name": "Svelte",           "src": "html",   "field": None,            "pat": r"__SVELTE|svelte-"},
    {"cat": "JS Framework", "name": "Ember.js",         "src": "html",   "field": None,            "pat": r"ember(?:\.min)?\.js"},

    # ── CDN / Infrastructure ──────────────────────────────────────────────────
    {"cat": "CDN",          "name": "Cloudflare",       "src": "header", "field": "CF-Ray",        "pat": r".+"},
    {"cat": "CDN",          "name": "Fastly",           "src": "header", "field": "X-Served-By",   "pat": r"cache-"},
    {"cat": "CDN",          "name": "Akamai",           "src": "header", "field": "X-Check-Cacheable","pat": r".+"},
    {"cat": "CDN",          "name": "AWS CloudFront",   "src": "header", "field": "X-Amz-Cf-Id",   "pat": r".+"},
    {"cat": "CDN",          "name": "Varnish",          "src": "header", "field": "X-Varnish",     "pat": r".+"},

    # ── Analytics / Marketing ─────────────────────────────────────────────────
    {"cat": "Analytics",    "name": "Google Analytics", "src": "html",   "field": None,            "pat": r"gtag\(|GA_MEASUREMENT_ID|google-analytics\.com"},
    {"cat": "Analytics",    "name": "Google Tag Manager","src": "html",  "field": None,            "pat": r"googletagmanager\.com"},
    {"cat": "Analytics",    "name": "Hotjar",           "src": "html",   "field": None,            "pat": r"hotjar\.com"},
    {"cat": "Analytics",    "name": "Mixpanel",         "src": "html",   "field": None,            "pat": r"mixpanel\.com"},

    # ── Security Tools ─────────────────────────────────────────────────────────
    {"cat": "Security",     "name": "reCAPTCHA",        "src": "html",   "field": None,            "pat": r"recaptcha\.net|grecaptcha"},
    {"cat": "Security",     "name": "hCaptcha",         "src": "html",   "field": None,            "pat": r"hcaptcha\.com"},
    {"cat": "Security",     "name": "Cloudflare Turnstile","src": "html","field": None,            "pat": r"challenges\.cloudflare\.com"},
]


def run_tech_detection(target_url: str, timeout: float = 10.0) -> dict:
    """
    Fetch the target URL and match against technology signatures.
    Returns grouped list of detected technologies.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    try:
        resp = requests.get(
            target_url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (CyberKit Tech Detector)"},
            verify=False,
        )
    except requests.RequestException as e:
        return {"error": str(e)}

    html_content = resp.text[:200_000]   # limit to 200KB
    detected: list[dict] = []
    seen: set[str] = set()

    for sig in SIGNATURES:
        key = f"{sig['cat']}/{sig['name']}"
        if key in seen:
            continue

        matched_val = ""
        try:
            if sig["src"] in ("header", "both"):
                field_val = resp.headers.get(sig["field"] or "", "")
                if re.search(sig["pat"], field_val, re.IGNORECASE):
                    matched_val = field_val[:100]
                    seen.add(key)
                    detected.append({
                        "category": sig["cat"],
                        "name":     sig["name"],
                        "evidence": f"{sig['field']}: {matched_val}",
                        "source":   "HTTP Header",
                    })
                    continue

            if sig["src"] in ("html", "both"):
                m = re.search(sig["pat"], html_content, re.IGNORECASE)
                if m:
                    seen.add(key)
                    detected.append({
                        "category": sig["cat"],
                        "name":     sig["name"],
                        "evidence": m.group(0)[:80],
                        "source":   "HTML Content",
                    })
        except re.error:
            pass

    # ── Group by category ─────────────────────────────────────────────────────
    grouped: dict[str, list] = {}
    for d in detected:
        grouped.setdefault(d["category"], []).append(d)

    return {
        "url":       target_url,
        "final_url": resp.url,
        "status":    resp.status_code,
        "tech_count": len(detected),
        "grouped":   grouped,
        "all":       detected,
    }
