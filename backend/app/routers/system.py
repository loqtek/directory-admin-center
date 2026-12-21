"""Settings about this software itself: the container's DNS servers, clearing stored data, and the factory reset.

Nothing here touches Active Directory or a domain controller: it only concerns what the console stores in /data.
"""
import ipaddress
import logging
import os
import secrets
import socket
import threading
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import config, crypto, db, dcstore, dnsconf, msgraph, permissions, sessions, snapshot
from ..sessions import audit, get as get_session

router = APIRouter(prefix="/api/settings", tags=["system"])
log = logging.getLogger("app.system")


def _admin(request: Request):
    s = get_session(request)
    permissions.require(s, "settings.manage")
    return s


# ------------------------------------------------------------------ DNS
class DnsIn(BaseModel):
    servers: list[str] = []      # empty: what Docker gives the container
    search: str = ""
    fallback: bool = True        # ask Docker's DNS too, when none of these answers
    force: bool = False


def _clean(b: DnsIn) -> dict:
    out = []
    for s in (x.strip() for x in b.servers):
        if not s:
            continue
        try:
            ip = ipaddress.ip_address(s)
        except ValueError:
            raise HTTPException(400, f"“{s}” isn't an IP address. DNS servers are entered by address, not by name.")
        if ip.is_unspecified or ip.is_multicast or getattr(ip, "scope_id", None):
            raise HTTPException(400, f"{s} can't be a DNS server")
        out.append(str(ip))
    out = list(dict.fromkeys(out))
    if len(out) > dnsconf.MAX_SERVERS:
        raise HTTPException(400, f"Enter at most {dnsconf.MAX_SERVERS} servers")
    search = b.search.strip().lower().rstrip(".")
    if search and (len(search) > 253 or not dnsconf.NAME.match(search)):
        raise HTTPException(400, "The search domain looks like ad.example.com")
    return {"servers": out, "search": search, "fallback": b.fallback}


def _names() -> list:
    """What this console has to look up: (label, name)."""
    out = [(d["name"], d["host"]) for d in dcstore.list_dcs(False)]
    mail = (db.get_setting("alerts") or {}).get("email") or {}
    if mail.get("enabled") and mail.get("host"):
        out.append(("Mail server", mail["host"]))
    mailserver = db.get_setting("stalwart") or {}
    if mailserver.get("enabled"):
        out.append(("Mail server (Stalwart)", mailserver["url"].split("//")[-1].split(":")[0]))
    if (db.get_setting("google") or {}).get("enabled"):
        out.append(("Google", "admin.googleapis.com"))
    if msgraph.enabled():
        out.append(("Microsoft 365", msgraph.CLOUDS[msgraph.get_config()["cloud"]]["login"].split("//")[1].split(":")[0]))
    seen, res = set(), []
    for label, name in out:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            if name.lower() not in seen and dnsconf.NAME.match(name):
                seen.add(name.lower())
                res.append((label, name))
    return res


def _test(servers, search) -> list:
    names = _names()
    rows = []
    for s in servers:
        for label, name in names or [("", search or "example.com")]:
            full = name if "." in name or not search else f"{name}.{search}"
            r = dnsconf.ask(s, full)
            rows.append({"server": s, "label": label, "name": full, **r})
            if not r["answered"]:
                break  # it won't answer the other questions either
    return rows


def _dns_view():
    cfg = dnsconf.get_config()
    return {**cfg, "can_change": dnsconf.can_change(), "current": dnsconf.current(), "docker": dnsconf.docker_servers(), "domains": sorted({d["domain"].lower() for d in dcstore.list_dcs() if d.get("domain")})}


@router.get("/dns")
def get_dns(request: Request):
    _admin(request)
    return _dns_view()


@router.post("/dns/test")
def test_dns(b: DnsIn, request: Request):
    """Ask each server for every name the console needs. Changes nothing."""
    _admin(request)
    cfg = _clean(b)
    return {"results": _test(cfg["servers"] or dnsconf.current(), cfg["search"])}


@router.put("/dns")
def save_dns(b: DnsIn, request: Request):
    s = _admin(request)
    cfg = _clean(b)
    if not dnsconf.can_change():
        raise HTTPException(409, "This container isn't allowed to change its DNS settings. Recreate it with the current image (docker compose up -d --build), "
                                 "or set “dns:” for it in docker-compose.yml.")
    results = _test(cfg["servers"], cfg["search"]) if cfg["servers"] else []
    if results and not b.force:
        # every DC has to be found by the first server that answers: that's the one the system will believe
        answering = [x for x in cfg["servers"] if any(r["server"] == x and r["answered"] for r in results)]
        bad = [r for r in results if answering and r["server"] == answering[0] and not r["ok"] and r["label"]]
        if not answering:
            raise HTTPException(409, "None of these servers answers: " + "; ".join(f"{r['server']} {r['error']}" for r in results))
        if bad:
            raise HTTPException(409, f"{answering[0]} answers, but " + "; ".join(f"it {r['error']}: {r['name']}" for r in bad))
    before = dnsconf.get_config()
    if not dnsconf.apply(cfg):
        raise HTTPException(409, "The container's DNS settings couldn't be changed")
    db.set_setting("dns", cfg)
    audit(s, "settings.dns", ", ".join(cfg["servers"]) or "Docker's DNS", True, {"before": before["servers"], "search": cfg["search"], "fallback": cfg["fallback"], "forced": b.force})
    return {**_dns_view(), "results": results}


# ------------------------------------------------------------------ stored data
def _dir_size(path) -> tuple:
    n = size = 0
    for root, _, files in os.walk(path):
        for f in files:
            try:
                size += os.path.getsize(os.path.join(root, f))
                n += 1
            except OSError:
                pass
    return n, size


def _count(table) -> int:
    return db.query(f"SELECT COUNT(*) AS n FROM {table}")[0]["n"]


def _empty_dir(path):
    for root, dirs, files in os.walk(path, topdown=False):
        for f in files:
            os.remove(os.path.join(root, f))
        for d in dirs:
            os.rmdir(os.path.join(root, d))


def _busy() -> str:
    """Why stored data can't be removed right now, or ''."""
    from . import dcbackup, dcjoin
    if any(j["state"] == "running" for j in dcjoin.JOBS.values()):
        return "A domain controller is being added or removed. Wait for that to finish."
    if dcbackup._run_lock.locked():
        return "A DC backup is running. Wait for it to finish."
    return ""


def _clear_macros():
    from . import macros
    for t in ("macros", "gpp_macros", "sw_deployments"):
        db.execute(f"DELETE FROM {t}")
    db.execute("DELETE FROM settings WHERE key IN ('macros_seeded', 'quick_actions')")
    macros.seed()


def _clear_certs():
    for t in ("pki_certs", "pki_requests", "pki_cas"):
        db.execute(f"DELETE FROM {t}")


def _clear_backups():
    from .dcbackup import BACKUP_DIR
    _empty_dir(BACKUP_DIR)


def _clear_notifications():
    for t in ("notifications", "notif_dismissed", "notif_seen"):
        db.execute(f"DELETE FROM {t}")


CLEAR = {"audit": lambda: db.execute("DELETE FROM audit"), "notifications": _clear_notifications, "snapshots": lambda: _empty_dir(snapshot.SNAP_DIR),
         "backups": _clear_backups, "macros": _clear_macros, "certificates": _clear_certs}


@router.get("/data")
def stored(request: Request):
    s = _admin(request)
    from .dcbackup import BACKUP_DIR, list_backups
    cas = db.doc_list("pki_cas")
    env = [k for k, on in (("AD_DCS", bool(config.AD_DCS)), ("LOCAL_ADMIN_USER", bool(os.environ.get("LOCAL_ADMIN_USER", "").strip() and os.environ.get("LOCAL_ADMIN_PASSWORD")))) if on]
    return {"items": [
                {"id": "audit", "count": _count("audit"), "size": None}, {"id": "notifications", "count": _count("notifications"), "size": None},
                {"id": "snapshots", "count": len(snapshot.list_meta()), "size": _dir_size(snapshot.SNAP_DIR)[1]},
                {"id": "backups", "count": len(list_backups()), "size": _dir_size(BACKUP_DIR)[1]},
                {"id": "macros", "count": _count("macros") + _count("gpp_macros") + _count("sw_deployments"), "size": None},
                {"id": "certificates", "count": _count("pki_certs") + len(cas), "size": None}],
            "ca_keys": [c["name"] for c in cas if c.get("key")], "env": env, "total": _dir_size(config.DATA_DIR)[1], "busy": _busy(),
            "can_factory": _full_admin(s), "needs_password": s.kind in ("ad", "local")}


class ClearIn(BaseModel):
    what: str


@router.post("/data/clear")
def clear(b: ClearIn, request: Request):
    s = _admin(request)
    if b.what not in CLEAR:
        raise HTTPException(400, "Unknown kind of data")
    if not _full_admin(s):
        raise HTTPException(403, "Only full administrators can clear data")
    if (why := _busy()):
        raise HTTPException(409, why)
    CLEAR[b.what]()
    db.execute("VACUUM")
    audit(s, "data.clear", b.what, True)  # after the audit log itself is cleared, this is its first line
    return {"ok": True}


# ------------------------------------------------------------------ factory reset
def _full_admin(s) -> bool:
    return s.kind == "ad" or s.role == "admin"


class FactoryIn(BaseModel):
    confirm: str
    password: str = ""


MARKER = os.path.join(config.DATA_DIR, ".factory-reset")


def _restart():
    """Start over in the same container: entrypoint.sh sees the marker, wipes /data and starts a new console.
    Replacing the process needs no Docker restart policy and leaves nothing of the old one in memory."""
    time.sleep(1.5)  # let the answer reach the browser
    try:
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except Exception:  # noqa: BLE001 - it's about to be deleted
        pass
    os.execv("/entrypoint.sh", ["/entrypoint.sh"])


@router.post("/data/factory-reset")
def factory_reset(b: FactoryIn, request: Request):
    s = _admin(request)
    if not _full_admin(s):
        raise HTTPException(403, "Only full administrators can do a factory reset")
    if b.confirm.strip() != "RESET":
        raise HTTPException(400, "Type RESET to confirm")
    if s.kind == "ad":
        good = secrets.compare_digest(s.password().encode(), b.password.encode())
    elif s.kind == "local":
        from .auth import _check_rate, _record_fail
        ip = request.client.host if request.client else "?"
        _check_rate(ip, s.username)
        rows = db.query("SELECT password_hash FROM local_users WHERE username=?", (s.username,))
        good = bool(rows) and crypto.verify_password(b.password, rows[0]["password_hash"])
        if not good:
            _record_fail(ip, s.username)
    else:
        good = True  # single sign-on: there's no password to ask for
    if not good:
        raise HTTPException(400, "That isn't your password")
    if (why := _busy()):
        raise HTTPException(409, why)
    log.warning("Factory reset started by %s", s.actor)
    db.set_setting("dns", dnsconf.DEFAULTS)
    dnsconf.apply(dnsconf.DEFAULTS)
    with open(MARKER, "w") as f:
        f.write(s.actor)
    with sessions._lock:
        sessions._sessions.clear()
    threading.Thread(target=_restart, daemon=True).start()
    return {"ok": True, "host": socket.gethostname()}
