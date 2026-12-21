"""Small SQLite persistence layer for app configuration and the audit log."""
import json
import os
import sqlite3
import threading
import time

from . import config

_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dcs (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS macros (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sw_deployments (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pki_cas (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pki_certs (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pki_requests (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS gpp_macros (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS local_users (
    username TEXT PRIMARY KEY, password_hash TEXT NOT NULL, role TEXT NOT NULL,
    display_name TEXT, disabled INTEGER NOT NULL DEFAULT 0, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL,
    actor_type TEXT NOT NULL, dc TEXT, action TEXT NOT NULL, target TEXT,
    success INTEGER NOT NULL, details TEXT
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
-- email: 0 no, 1 to send, 2 sent, 3 'resolved' to send, 4 'resolved' sent. needs: permission to see it in the bell.
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT, rule TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
    title TEXT NOT NULL, detail TEXT NOT NULL, link TEXT NOT NULL, needs TEXT NOT NULL, ts REAL NOT NULL, last_ts REAL NOT NULL,
    count INTEGER NOT NULL, resolved REAL, bell INTEGER NOT NULL, email INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS notif_dismissed (actor TEXT NOT NULL, nid INTEGER NOT NULL, PRIMARY KEY (actor, nid));
CREATE TABLE IF NOT EXISTS totp (
    key TEXT PRIMARY KEY, name TEXT NOT NULL, secret TEXT NOT NULL, last_counter INTEGER NOT NULL, recovery TEXT NOT NULL,
    created REAL NOT NULL, used REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notif_seen (actor TEXT PRIMARY KEY, ts REAL NOT NULL);
"""


def conn() -> sqlite3.Connection:
    global _conn
    with _lock:
        if _conn is None:
            os.makedirs(config.DATA_DIR, exist_ok=True)
            _conn = sqlite3.connect(os.path.join(config.DATA_DIR, "app.db"), check_same_thread=False)
            _conn.row_factory = sqlite3.Row
            _conn.execute("PRAGMA journal_mode=WAL")
            _conn.executescript(SCHEMA)
            cols = [r[1] for r in _conn.execute("PRAGMA table_info(local_users)")]
            if "must_change" not in cols:  # added later: a password that has to be replaced at sign-in
                _conn.execute("ALTER TABLE local_users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 0")
            _conn.commit()
        return _conn


def execute(sql: str, params=()):
    with _lock:
        c = conn()
        cur = c.execute(sql, params)
        c.commit()
        return cur


def query(sql: str, params=()):
    with _lock:
        return [dict(r) for r in conn().execute(sql, params).fetchall()]


# ---- settings ----

def get_setting(key: str, default=None):
    rows = query("SELECT value FROM settings WHERE key=?", (key,))
    return json.loads(rows[0]["value"]) if rows else default


def set_setting(key: str, value):
    execute("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)))


# ---- JSON document tables (dcs, macros) ----

def doc_list(table: str):
    out = []
    for r in query(f"SELECT id, data FROM {table} ORDER BY id"):
        d = json.loads(r["data"])
        d["id"] = r["id"]
        out.append(d)
    return out


def doc_get(table: str, id_: int):
    rows = query(f"SELECT id, data FROM {table} WHERE id=?", (id_,))
    if not rows:
        return None
    d = json.loads(rows[0]["data"])
    d["id"] = rows[0]["id"]
    return d


def doc_save(table: str, data: dict) -> int:
    data = dict(data)
    id_ = data.pop("id", None)
    if id_:
        execute(f"UPDATE {table} SET data=? WHERE id=?", (json.dumps(data), id_))
        return id_
    return execute(f"INSERT INTO {table}(data) VALUES(?)", (json.dumps(data),)).lastrowid


def doc_delete(table: str, id_: int):
    execute(f"DELETE FROM {table} WHERE id=?", (id_,))


# ---- audit ----

def audit(actor: str, actor_type: str, dc: str, action: str, target: str, success: bool, details=None):
    execute("INSERT INTO audit(ts, actor, actor_type, dc, action, target, success, details) VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), actor, actor_type, dc, action, target, 1 if success else 0,
             json.dumps(details, default=str) if details is not None else None))
