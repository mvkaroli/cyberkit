"""
modules/subdomain_finder.py
High-speed multithreaded subdomain enumeration using DNS resolution.
Supports large wordlists (10k–100k+ entries) efficiently.
"""

import socket
import concurrent.futures
import os


# ── Built-in wordlist (used when no file provided) ────────────────────────────
BUILTIN_WORDLIST = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "ns3", "ns4", "mx", "vpn", "remote", "dev", "staging", "test", "api",
    "admin", "portal", "blog", "shop", "store", "cdn", "media", "img",
    "images", "static", "assets", "app", "apps", "mobile", "m", "beta",
    "alpha", "old", "new", "secure", "login", "auth", "sso", "id",
    "accounts", "account", "user", "users", "forum", "forums", "community",
    "wiki", "docs", "documentation", "help", "support", "kb", "status",
    "monitor", "monitoring", "dashboard", "panel", "cpanel", "whm",
    "webdisk", "mysql", "db", "database", "sql", "redis", "mongo",
    "git", "gitlab", "github", "jenkins", "ci", "cd", "jira", "confluence",
    "slack", "chat", "meet", "video", "stream", "live", "news", "press",
    "about", "contact", "careers", "jobs", "legal", "privacy", "tos",
    "download", "downloads", "upload", "uploads", "files", "file",
    "backup", "backups", "archive", "archives", "old2", "v1", "v2",
    "sandbox", "demo", "preview", "uat", "qa", "prod", "production",
    "internal", "intranet", "extranet", "corp", "corporate",
    "cloud", "aws", "gcp", "azure", "k8s", "docker",
    "proxy", "gateway", "firewall", "vpn2", "ssh", "rdp",
    "mail2", "smtp2", "smtp3", "pop3", "imap", "exchange",
    "webmaster", "postmaster", "abuse", "noc", "ops", "devops",
    "marketing", "sales", "hr", "finance", "legal2", "compliance",
    "training", "learn", "academy", "edu", "research",
    "partner", "partners", "affiliate", "affiliates", "reseller",
    "b2b", "b2c", "enterprise", "pro", "plus", "premium",
    "ios", "android", "mobile2", "tablet", "tv",
    "search", "map", "maps", "geo", "location",
    "pay", "payment", "payments", "checkout", "cart",
    "analytics", "stats", "metrics", "tracking", "pixel",
    "smtp-relay", "mx1", "mx2", "mail-relay", "outbound",
]


def resolve_subdomain(domain: str, subdomain: str, timeout: float = 1.5) -> dict | None:
    """
    Attempt to resolve subdomain.domain via DNS.
    Returns dict if resolves, None if not found.
    """
    full = f"{subdomain}.{domain}"
    # Set per-thread socket timeout
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        ips = socket.gethostbyname_ex(full)[2]
        return {
            "subdomain": full,
            "ips":       ", ".join(ips),
            "status":    "live",
        }
    except (socket.gaierror, socket.herror, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def load_wordlist(wordlist_path: str | None) -> list[str]:
    """Load wordlist from file or fall back to built-in list."""
    if wordlist_path and os.path.isfile(wordlist_path):
        try:
            with open(wordlist_path, "r", errors="ignore") as f:
                words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
            return words
        except Exception:
            pass
    return BUILTIN_WORDLIST


def run_subdomain_enum(
    domain: str,
    wordlist_path: str | None = None,
    threads: int = 200,
    timeout: float = 1.5,
) -> dict:
    """
    Main entry point for subdomain enumeration.

    Args:
        domain:        Base domain (e.g. "example.com")
        wordlist_path: Path to wordlist file (optional)
        threads:       Concurrent resolver threads
        timeout:       DNS resolution timeout per entry

    Returns dict with found subdomains + metadata.
    """
    # Basic domain sanitisation
    domain = domain.strip().lower()
    domain = domain.replace("http://", "").replace("https://", "").split("/")[0]

    if not domain or "." not in domain:
        return {"error": f"Invalid domain: '{domain}'"}

    words   = load_wordlist(wordlist_path)
    threads = min(threads, 500)

    found: list[dict] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(resolve_subdomain, domain, word, timeout): word
            for word in words
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    # Sort alphabetically
    found.sort(key=lambda x: x["subdomain"])

    return {
        "domain":       domain,
        "wordlist_size": len(words),
        "found_count":  len(found),
        "subdomains":   found,
    }
