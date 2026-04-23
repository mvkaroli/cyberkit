"""
modules/dir_bruteforce.py
High-speed multithreaded directory / path brute forcer.
Shows results for status codes: 200, 301, 302, 403, 401.
"""

import concurrent.futures
import requests
import os
from urllib.parse import urljoin


# Codes we care about
INTERESTING_CODES = {200, 201, 301, 302, 307, 401, 403}

# Built-in common paths (used when no wordlist provided)
BUILTIN_PATHS = [
    "admin", "login", "dashboard", "panel", "wp-admin", "wp-login.php",
    "administrator", "admin.php", "admin.html", "adminpanel",
    "phpmyadmin", "pma", "mysql", "database", "db",
    "api", "api/v1", "api/v2", "api/docs", "swagger", "swagger-ui",
    "docs", "documentation", "help", "support", "wiki",
    "config", "configuration", "settings", "setup", "install",
    "backup", "backups", "backup.zip", "backup.tar.gz", "db.sql",
    "test", "testing", "dev", "development", "staging", "beta",
    "static", "assets", "public", "uploads", "files", "media", "images",
    "js", "css", "fonts", "vendor", "lib", "libs", "node_modules",
    "robots.txt", "sitemap.xml", "sitemap.txt", ".htaccess", ".env",
    "web.config", "composer.json", "package.json", "Dockerfile",
    "README.md", "CHANGELOG.md", "LICENSE", ".git",
    "server-status", "server-info", "nginx_status", "status",
    "health", "healthz", "ping", "metrics", "monitor",
    "user", "users", "account", "accounts", "profile", "profiles",
    "register", "signup", "sign-up", "forgot", "reset", "password",
    "search", "query", "results", "feed", "rss", "atom",
    "blog", "news", "posts", "articles", "category", "tag",
    "shop", "store", "cart", "checkout", "product", "products",
    "download", "downloads", "upload", "cdn",
    "cgi-bin", "cgi", "scripts", "bin", "exec",
    "xmlrpc.php", "wp-content", "wp-includes", "wp-config.php",
    "index.php", "index.html", "index.htm", "default.asp",
    "404.html", "500.html", "error.html",
    "old", "new", "v1", "v2", "v3", "archive",
    "mail", "webmail", "email", "smtp",
    "shell", "cmd", "console", "terminal", "exec.php",
    "info.php", "phpinfo.php", "test.php", "debug",
    "trace", "logs", "log", "access.log", "error.log",
    "private", "secret", "hidden", "secure", "internal",
    "socket.io", "graphql", "rest", "soap", "wsdl",
    "oauth", "auth", "sso", "token", "jwt",
    "jenkins", "gitlab", "git", "svn", "repo",
    "jira", "confluence", "redmine",
    "kibana", "grafana", "prometheus", "elasticsearch",
    "redis", "mongo", "memcached",
]

# Sessions are reused per thread for performance
_SESSION_LOCAL = {}


def _get_session() -> requests.Session:
    """Return a thread-local requests Session for connection reuse."""
    import threading
    tid = threading.get_ident()
    if tid not in _SESSION_LOCAL:
        s = requests.Session()
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; CyberKit/1.0; +https://github.com/cyberkit)",
            "Accept": "*/*",
        })
        _SESSION_LOCAL[tid] = s
    return _SESSION_LOCAL[tid]


def probe_path(base_url: str, path: str, timeout: float = 4.0) -> dict | None:
    """
    Probe base_url/path with a HEAD request (falls back to GET).
    Returns result dict if status code is interesting, else None.
    """
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    session = _get_session()
    try:
        # Try HEAD first (no body → faster)
        resp = session.head(url, timeout=timeout, allow_redirects=False)
        if resp.status_code == 405:
            # HEAD not allowed → try GET
            resp = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
            resp.close()

        if resp.status_code in INTERESTING_CODES:
            # Try to get content length from headers
            size = resp.headers.get("Content-Length", "")
            return {
                "url":     url,
                "path":    "/" + path.lstrip("/"),
                "status":  resp.status_code,
                "size":    size,
                "server":  resp.headers.get("Server", ""),
                "redirect": resp.headers.get("Location", ""),
            }
    except requests.RequestException:
        pass
    return None


def load_wordlist(wordlist_path: str | None) -> list[str]:
    if wordlist_path and os.path.isfile(wordlist_path):
        try:
            with open(wordlist_path, "r", errors="ignore") as f:
                return [l.strip() for l in f if l.strip() and not l.startswith("#")]
        except Exception:
            pass
    return BUILTIN_PATHS


def run_dir_bruteforce(
    target_url: str,
    wordlist_path: str | None = None,
    threads: int = 50,
    timeout: float = 4.0,
) -> dict:
    """
    Main entry point for directory brute forcing.

    Args:
        target_url:    Full base URL (e.g. "https://example.com")
        wordlist_path: Optional path to wordlist file
        threads:       Concurrent workers (keep ≤100 to avoid bans)
        timeout:       Request timeout in seconds

    Returns dict with found paths + metadata.
    """
    # Normalise URL
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url
    target_url = target_url.rstrip("/")

    paths   = load_wordlist(wordlist_path)
    threads = min(threads, 150)
    found: list[dict] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {
            pool.submit(probe_path, target_url, path, timeout): path
            for path in paths
        }
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)

    # Sort by status code then path
    found.sort(key=lambda x: (x["status"], x["path"]))

    return {
        "target":      target_url,
        "paths_tested": len(paths),
        "found_count": len(found),
        "results":     found,
    }
