"""
modules/db.py
SQLite storage for scan results + CSV export.
"""

import sqlite3
import json
import csv
import io
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), "database", "cyberkit.db")


def get_conn():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS scan_results (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            tool        TEXT NOT NULL,
            target      TEXT NOT NULL,
            result_json TEXT NOT NULL,
            summary     TEXT,
            scanned_at  TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def save_result(tool: str, target: str, result: dict, summary: str = "") -> int:
    conn = get_conn()
    c = conn.cursor()
    c.execute(
        "INSERT INTO scan_results (tool, target, result_json, summary, scanned_at) VALUES (?,?,?,?,?)",
        (tool, target, json.dumps(result), summary, datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    )
    rid = c.lastrowid
    conn.commit()
    conn.close()
    return rid


def get_all_results(limit: int = 200) -> list[dict]:
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT id,tool,target,summary,scanned_at FROM scan_results ORDER BY scanned_at DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return rows


def get_result_by_id(rid: int) -> dict | None:
    conn = get_conn()
    c = conn.cursor()
    c.execute("SELECT * FROM scan_results WHERE id=?", (rid,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    try:
        d["result"] = json.loads(d["result_json"])
    except Exception:
        d["result"] = {}
    return d


def export_csv() -> str:
    """Return all results as CSV string."""
    rows = get_all_results(limit=10000)
    out = io.StringIO()
    w = csv.DictWriter(out, fieldnames=["id", "tool", "target", "summary", "scanned_at"])
    w.writeheader()
    w.writerows(rows)
    return out.getvalue()


def delete_result(rid: int):
    conn = get_conn()
    conn.execute("DELETE FROM scan_results WHERE id=?", (rid,))
    conn.commit()
    conn.close()


def clear_all():
    conn = get_conn()
    conn.execute("DELETE FROM scan_results")
    conn.commit()
    conn.close()
