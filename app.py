"""
app.py  –  CyberKit  |  Flask Backend
============================================================
All scan tools run in background threads to avoid blocking Flask.
Results are streamed back as JSON.

API Routes:
  POST /api/port-scan         → port scanner
  POST /api/subdomain         → subdomain enum
  POST /api/dir-brute         → directory bruteforce
  POST /api/headers           → HTTP header analysis
  POST /api/tech-detect       → technology detector
  POST /api/whois             → WHOIS lookup
  POST /api/ip-info           → IP geolocation
  POST /api/password          → password strength
  GET  /api/history           → saved scan history
  GET  /api/export-csv        → download CSV
  POST /api/delete/<id>       → delete a result
  POST /api/clear             → clear all results
  GET  /                      → main UI
"""

import os
import io
from flask import Flask, render_template, request, jsonify, send_file

# Local modules
from modules.port_scanner   import run_port_scan
from modules.subdomain_finder import run_subdomain_enum
from modules.dir_bruteforce import run_dir_bruteforce
from modules.header_analyzer import run_header_analysis
from modules.tech_detector  import run_tech_detection
from modules.extras         import run_whois, run_ip_info, check_password_strength
from modules.db             import (
    init_db, save_result, get_all_results,
    get_result_by_id, export_csv, delete_result, clear_all
)

# ── App setup ─────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

# Suppress urllib3 SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Initialise DB on startup
with app.app_context():
    init_db()


# ── Helper ────────────────────────────────────────────────────────────────────
def _err(msg: str, code: int = 400):
    return jsonify({"error": msg}), code

def _require(*fields):
    """Extract and validate required JSON fields."""
    data = request.get_json(silent=True) or {}
    missing = [f for f in fields if not data.get(f, "").strip()]
    if missing:
        return None, f"Missing required field(s): {', '.join(missing)}"
    return data, None


# ── UI Route ──────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")


# ── Port Scanner ──────────────────────────────────────────────────────────────
@app.route("/api/port-scan", methods=["POST"])
def api_port_scan():
    data, err = _require("target")
    if err: return _err(err)

    target     = data["target"].strip()
    port_range = data.get("port_range", "1-1024").strip() or "1-1024"
    threads    = int(data.get("threads", 300))
    timeout    = float(data.get("timeout", 0.5))

    result = run_port_scan(target, port_range, threads, timeout)
    if "error" not in result:
        summary = f"{result['open_count']} open ports found on {result['ip']}"
        save_result("Port Scanner", target, result, summary)
    return jsonify(result)


# ── Subdomain Enumeration ─────────────────────────────────────────────────────
@app.route("/api/subdomain", methods=["POST"])
def api_subdomain():
    data, err = _require("domain")
    if err: return _err(err)

    domain  = data["domain"].strip()
    threads = int(data.get("threads", 200))
    timeout = float(data.get("timeout", 1.5))

    result = run_subdomain_enum(domain, None, threads, timeout)
    if "error" not in result:
        summary = f"{result['found_count']} subdomains found for {domain}"
        save_result("Subdomain Enum", domain, result, summary)
    return jsonify(result)


# ── Directory Brute Forcer ────────────────────────────────────────────────────
@app.route("/api/dir-brute", methods=["POST"])
def api_dir_brute():
    data, err = _require("url")
    if err: return _err(err)

    url     = data["url"].strip()
    threads = int(data.get("threads", 50))
    timeout = float(data.get("timeout", 4.0))

    result = run_dir_bruteforce(url, None, threads, timeout)
    if "error" not in result:
        summary = f"{result['found_count']} paths found on {url}"
        save_result("Dir Brute Force", url, result, summary)
    return jsonify(result)


# ── Header Analyzer ───────────────────────────────────────────────────────────
@app.route("/api/headers", methods=["POST"])
def api_headers():
    data, err = _require("url")
    if err: return _err(err)

    url    = data["url"].strip()
    result = run_header_analysis(url)
    if "error" not in result:
        summary = f"Security Grade: {result['grade']} ({result['sec_score']}/100) — {result['missing_count']} headers missing"
        save_result("Header Analyzer", url, result, summary)
    return jsonify(result)


# ── Technology Detector ───────────────────────────────────────────────────────
@app.route("/api/tech-detect", methods=["POST"])
def api_tech_detect():
    data, err = _require("url")
    if err: return _err(err)

    url    = data["url"].strip()
    result = run_tech_detection(url)
    if "error" not in result:
        names   = [t["name"] for t in result.get("all", [])][:5]
        summary = f"Detected: {', '.join(names) or 'Nothing found'}"
        save_result("Tech Detector", url, result, summary)
    return jsonify(result)


# ── WHOIS ─────────────────────────────────────────────────────────────────────
@app.route("/api/whois", methods=["POST"])
def api_whois():
    data, err = _require("domain")
    if err: return _err(err)

    domain = data["domain"].strip()
    result = run_whois(domain)
    if "error" not in result:
        reg = result.get("registrar", "")
        exp = result.get("expiry_date", "")
        summary = f"Registrar: {reg[:40]} | Expiry: {exp[:20]}"
        save_result("WHOIS Lookup", domain, result, summary)
    return jsonify(result)


# ── IP Info ───────────────────────────────────────────────────────────────────
@app.route("/api/ip-info", methods=["POST"])
def api_ip_info():
    data, err = _require("target")
    if err: return _err(err)

    target = data["target"].strip()
    result = run_ip_info(target)
    if "error" not in result:
        summary = f"{result.get('query','')}, {result.get('city','')}, {result.get('country','')}, {result.get('isp','')}"
        save_result("IP Info", target, result, summary)
    return jsonify(result)


# ── Password Strength ─────────────────────────────────────────────────────────
@app.route("/api/password", methods=["POST"])
def api_password():
    data = request.get_json(silent=True) or {}
    pw   = data.get("password", "")
    if not pw:
        return _err("Password cannot be empty.")
    result = check_password_strength(pw)
    # Don't save passwords to DB
    return jsonify(result)


# ── Scan History ──────────────────────────────────────────────────────────────
@app.route("/api/history")
def api_history():
    rows = get_all_results(limit=100)
    return jsonify(rows)


@app.route("/api/history/<int:rid>")
def api_history_detail(rid: int):
    row = get_result_by_id(rid)
    if not row:
        return _err("Not found", 404)
    return jsonify(row)


# ── CSV Export ────────────────────────────────────────────────────────────────
@app.route("/api/export-csv")
def api_export_csv():
    csv_data = export_csv()
    return send_file(
        io.BytesIO(csv_data.encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name="cyberkit_results.csv",
    )


# ── Delete / Clear ────────────────────────────────────────────────────────────
@app.route("/api/delete/<int:rid>", methods=["POST"])
def api_delete(rid: int):
    delete_result(rid)
    return jsonify({"ok": True})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    clear_all()
    return jsonify({"ok": True})


# ── Run ───────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("=" * 58)
    print("  🔐  CyberKit  |  http://127.0.0.1:5000")
    print("  ⚠️   For educational and ethical use only")
    print("=" * 58)
    app.run(debug=True, port=5000, threaded=True)
