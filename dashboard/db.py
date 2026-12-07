"""db.py - small SQLite store for scans and the audit log."""
import os
import sqlite3
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trustscan.db")


def _conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT, hostname TEXT, os TEXT, arch TEXT,
            created TEXT, total INTEGER, outdated INTEGER
        );
        CREATE TABLE IF NOT EXISTS items (
            scan_id INTEGER, name TEXT, version TEXT, publisher TEXT,
            category TEXT, outdated INTEGER,
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, ip TEXT, event TEXT, result TEXT, session TEXT
        );
        """)


def now():
    return datetime.now().strftime("%d %b %Y, %H:%M")


def save_scan(ip, system, items):
    outdated = sum(1 for i in items if i["outdated"])
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO scans (ip, hostname, os, arch, created, total, outdated) VALUES (?,?,?,?,?,?,?)",
            (ip, system.get("hostname", ""), system.get("os", ""), system.get("arch", ""),
             now(), len(items), outdated))
        sid = cur.lastrowid
        c.executemany(
            "INSERT INTO items VALUES (?,?,?,?,?,?)",
            [(sid, i["name"], i["version"], i["publisher"], i["category"], int(i["outdated"])) for i in items])
    return sid


def get_scan(sid):
    with _conn() as c:
        scan = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
        if not scan:
            return None, []
        items = c.execute("SELECT * FROM items WHERE scan_id=? ORDER BY name COLLATE NOCASE", (sid,)).fetchall()
    return dict(scan), [dict(i) for i in items]


def list_scans():
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM scans ORDER BY id DESC")]


def log_audit(ip, event, result, session=""):
    with _conn() as c:
        c.execute("INSERT INTO audit (ts, ip, event, result, session) VALUES (?,?,?,?,?)",
                  (now(), ip, event, result, str(session or "")))


def list_audit():
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM audit ORDER BY id DESC")]