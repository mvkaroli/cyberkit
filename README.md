# 🔐 CyberKit – Cybersecurity Toolkit

A fast, multithreaded web-based cybersecurity analysis suite for educational and ethical use. Built with Python (Flask) and a terminal-aesthetic dark UI.

> ⚠️ **Ethical Use Only** — Only scan systems you own or have explicit written permission to test.

---

## 📁 Project Structure

```
cyberkit/
├── app.py                     ← Flask app + all API routes
├── requirements.txt
├── README.md
│
├── modules/
│   ├── __init__.py
│   ├── port_scanner.py        ← TCP port scan + banner grabbing
│   ├── subdomain_finder.py    ← DNS subdomain enumeration
│   ├── dir_bruteforce.py      ← HTTP directory brute forcing
│   ├── header_analyzer.py     ← HTTP security header analysis
│   ├── tech_detector.py       ← Web technology fingerprinting
│   ├── extras.py              ← WHOIS, IP info, password checker
│   └── db.py                  ← SQLite storage + CSV export
│
├── templates/
│   └── index.html             ← Full single-page UI
│
├── static/
│   └── js/
│       └── main.js            ← All frontend JavaScript
│
└── database/
    └── cyberkit.db            ← SQLite DB (auto-created)
```

---

## ⚙️ Setup Instructions

### 1. Prerequisites
- Python 3.10 or higher
- pip

### 2. Create Virtual Environment (Recommended)
```bash
# Windows
python -m venv venv
venv\Scripts\activate

# macOS / Linux
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Run the App
```bash
python app.py
```

### 5. Open in Browser
```
http://127.0.0.1:5000
```

---

## 🛠️ Tools Overview

### 🔌 Port Scanner
- Multithreaded TCP connect scan (up to 500 threads)
- Default range: 1–1024 (customisable up to 65535)
- Banner grabbing for 150+ service signatures
- Example target: `scanme.nmap.org` (authorised for scanning)

### 🌐 Subdomain Enumerator
- DNS resolution-based brute force
- Built-in 120+ entry wordlist
- Up to 200 concurrent DNS resolvers
- Shows live subdomains with resolved IPs

### 📂 Directory Brute Forcer
- HTTP HEAD/GET probe with session reuse
- Built-in 100+ path wordlist
- Reports: 200, 301, 302, 401, 403
- Shows path, status code, size, redirect

### 🛡️ HTTP Header Analyzer
- Checks for 10 critical security headers
- Severity-rated (HIGH/MEDIUM/LOW)
- Security grade A–F with score 0–100
- Detects info-leaking headers (Server, X-Powered-By, etc.)
- Cookie flag analysis (HttpOnly, Secure, SameSite)

### 🔍 Technology Detector
- 50+ technology signatures
- Covers: Web Servers, Backend langs, CMS, JS Frameworks, CDN, Analytics
- Dual-source matching: HTTP headers + HTML content
- Pattern matching via compiled regex

### 📋 WHOIS Lookup
- Direct TCP socket query to WHOIS servers
- Parses: registrar, dates, nameservers, status, DNSSEC
- Raw WHOIS output included
- Auto-follows WHOIS referrals

### 🌍 IP Information
- Geolocation via ip-api.com (free, no API key)
- Returns: country, region, city, ISP, org, ASN, coordinates
- Google Maps link for coordinates
- Works with both IP addresses and domain names

### 🔐 Password Strength Checker
- Live analysis as you type
- Checks: length, character variety, entropy, common passwords, patterns
- Estimated crack time calculation
- Grade A–F with detailed breakdown
- Passwords are **never stored**

---

## 🗄️ Data Storage & Export

- All scan results saved to `database/cyberkit.db` (SQLite)
- View history via sidebar "Scan History" button
- Export all results as CSV via "Export CSV"
- Delete individual scans or clear all

---

## 🌐 API Reference

| Method | Endpoint            | Body Fields                          |
|--------|---------------------|--------------------------------------|
| POST   | `/api/port-scan`    | `target`, `port_range`, `threads`    |
| POST   | `/api/subdomain`    | `domain`, `threads`                  |
| POST   | `/api/dir-brute`    | `url`, `threads`                     |
| POST   | `/api/headers`      | `url`                                |
| POST   | `/api/tech-detect`  | `url`                                |
| POST   | `/api/whois`        | `domain`                             |
| POST   | `/api/ip-info`      | `target`                             |
| POST   | `/api/password`     | `password`                           |
| GET    | `/api/history`      | —                                    |
| GET    | `/api/export-csv`   | —                                    |

---

## ⚡ Performance Notes

- Port scanner uses `concurrent.futures.ThreadPoolExecutor` with configurable thread count
- Subdomain enum uses 200 concurrent DNS resolvers by default
- Directory brute forcer reuses HTTP sessions per thread (connection pooling)
- Tech detector limits HTML scan to 200KB for speed
- All tools complete in seconds on standard hardware

---

## 🐛 Troubleshooting

**"ModuleNotFoundError: No module named 'flask'"**
```bash
pip install flask requests beautifulsoup4
```

**Port scan takes too long**
Reduce thread count or narrow the port range. Scanning 1-65535 can take several minutes.

**WHOIS returns empty data**
Some TLDs have restricted WHOIS servers. Try the raw output at the bottom of results.

**IP info returns error**
ip-api.com has a limit of 45 requests/minute for free tier. Wait a moment and retry.

---

*Built for educational purposes — CyberKit © 2024*
