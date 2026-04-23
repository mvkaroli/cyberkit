"""
modules/port_scanner.py
High-speed multithreaded TCP port scanner with banner grabbing.
"""

import socket
import concurrent.futures
from typing import Optional

# ── Service name map (common ports) ──────────────────────────────────────────
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
    6443: "Kubernetes", 9200: "Elasticsearch", 11211: "Memcached",
    161: "SNMP", 389: "LDAP", 636: "LDAPS", 1433: "MSSQL",
    1521: "Oracle", 2181: "Zookeeper", 9092: "Kafka",
}

# Banner probe payloads per service
BANNER_PROBES = {
    21:  b"",           # FTP sends banner on connect
    22:  b"",           # SSH sends banner on connect
    25:  b"EHLO test\r\n",
    80:  b"HEAD / HTTP/1.0\r\n\r\n",
    8080:b"HEAD / HTTP/1.0\r\n\r\n",
    443: b"HEAD / HTTP/1.0\r\n\r\n",
}


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """
    Attempt to grab a banner from an open port.
    Returns the first line of the response or empty string.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            probe = BANNER_PROBES.get(port, b"\r\n")
            if probe:
                s.sendall(probe)
            s.settimeout(timeout)
            data = s.recv(1024).decode("utf-8", errors="ignore").strip()
            # Return first non-empty line
            for line in data.splitlines():
                line = line.strip()
                if line:
                    return line[:120]
    except Exception:
        pass
    return ""


def scan_port(ip: str, port: int, timeout: float = 0.5) -> Optional[dict]:
    """
    Attempt a TCP connection to (ip, port).
    Returns dict if open, None if closed/filtered.
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            service = SERVICE_MAP.get(port, "Unknown")
            banner  = grab_banner(ip, port)
            return {
                "port":    port,
                "state":   "open",
                "service": service,
                "banner":  banner,
            }
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None


def run_port_scan(
    target: str,
    port_range: str = "1-1024",
    threads: int = 300,
    timeout: float = 0.5,
) -> dict:
    """
    Main entry point.

    Args:
        target:     IP address or hostname
        port_range: "1-1024", "1-65535", or "80,443,8080"
        threads:    Thread pool size (default 300)
        timeout:    Per-port TCP timeout in seconds

    Returns dict with open ports list + metadata.
    """
    # ── Resolve hostname ──────────────────────────────────────────────────────
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror as e:
        return {"error": f"Could not resolve '{target}': {e}"}

    # ── Parse port range ──────────────────────────────────────────────────────
    ports: list[int] = []
    try:
        if "-" in port_range:
            start, end = port_range.split("-", 1)
            ports = list(range(int(start), int(end) + 1))
        else:
            ports = [int(p.strip()) for p in port_range.split(",") if p.strip()]
    except ValueError:
        return {"error": f"Invalid port range: '{port_range}'"}

    if not ports:
        return {"error": "No ports to scan."}

    # Clamp thread count
    threads = min(threads, 500)

    # ── Multithreaded scan ────────────────────────────────────────────────────
    open_ports: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(scan_port, ip, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)

    # Sort by port number
    open_ports.sort(key=lambda x: x["port"])

    return {
        "target":     target,
        "ip":         ip,
        "port_range": port_range,
        "total_scanned": len(ports),
        "open_count": len(open_ports),
        "open_ports": open_ports,
    }
