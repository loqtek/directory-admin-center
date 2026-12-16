"""The bell in the header, and Settings > Alerts & email."""
import re
import secrets
import time

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import alerts, crypto, db, dcstore, permissions, sessions
from ..sessions import audit, get as get_session

router = APIRouter(prefix="/api/notifications", tags=["notifications"])
settings_router = APIRouter(prefix="/api/settings/alerts", tags=["notifications"])


# ------------------------------------------------------------------ bell
def _visible(s, limit=100):
    rows = db.query("SELECT * FROM notifications WHERE bell=1 AND id NOT IN (SELECT nid FROM notif_dismissed WHERE actor=?) "
                    "ORDER BY (resolved IS NULL AND kind='condition') DESC, last_ts DESC LIMIT ?", (s.actor, limit))
    return [r for r in rows if not r["needs"] or permissions.has(s, r["needs"])]


@router.get("")
def listing(request: Request):
    s = get_session(request)
    seen = (db.query("SELECT ts FROM notif_seen WHERE actor=?", (s.actor,)) or [{"ts": 0}])[0]["ts"]
    rows = _visible(s)
    items = [{k: r[k] for k in ("id", "rule", "kind", "severity", "title", "detail", "link", "ts", "last_ts", "count", "resolved")}
             # a condition is news when it starts, an event each time it happens again
             | {"unread": r["resolved"] is None and (r["last_ts"] if r["kind"] == "event" else r["ts"]) > seen, "emailed": r["email"] in (2, 4)} for r in rows]
    return {"items": items, "unread": sum(1 for i in items if i["unread"]), "open": sum(1 for i in items if i["kind"] == "condition" and not i["resolved"])}


@router.post("/seen")
def seen(request: Request):
    s = get_session(request)
    db.execute("INSERT INTO notif_seen(actor, ts) VALUES(?,?) ON CONFLICT(actor) DO UPDATE SET ts=excluded.ts", (s.actor, time.time()))
    return {"ok": True}


class DismissIn(BaseModel):
    id: int | None = None     # None: everything


@router.post("/dismiss")
def dismiss(b: DismissIn, request: Request):
    """Hide notifications for the person who asks. Others keep seeing them, and a problem that comes back is a new one."""
    s = get_session(request)
    for i in [b.id] if b.id is not None else [r["id"] for r in _visible(s, 5000)]:
        db.execute("INSERT OR IGNORE INTO notif_dismissed(actor, nid) VALUES(?,?)", (s.actor, i))
    return {"ok": True}


# ------------------------------------------------------------------ settings
def _admin(request: Request):
    s = get_session(request)
    permissions.require(s, "settings.manage")
    return s


def _view():
    from .live import SOURCES
    c = alerts.get_config()
    e = {k: v for k, v in c["email"].items() if k != "password"}
    return {"rules": [{"id": r[0], "group": r[1], "label": r[2], "hint": r[3], "severity": r[4], "number_label": r[7][0] if r[7] else None, **c["rules"][r[0]]} for r in alerts.RULES],
            "custom": c["custom"], "email": {**e, "has_password": bool(c["email"]["password"])}, "sources": [{"id": k, "label": v} for k, v in alerts.SOURCES.items()],
            "logs": [{"id": k, "label": v["label"]} for k, v in SOURCES.items()],
            "dcs": [{"id": d["id"], "name": d["name"]} for d in dcstore.list_dcs(False) if d.get("type") != "windows" and d["ssh"].get("enabled")],
            "service_account": bool(sessions.service_account()), "checked": alerts.STATUS["last"], "ad_ok": alerts.STATUS["ad"]}


@settings_router.get("")
def get_settings(request: Request):
    _admin(request)
    return _view()


class RuleIn(BaseModel):
    bell: bool
    email: bool
    number: int | None = None


class CustomIn(BaseModel):
    id: str = ""
    name: str
    source: str
    text: str
    severity: str = "warning"
    bell: bool = True
    email: bool = False
    enabled: bool = True
    dc_id: int = 0
    log: str = "samba"


class EmailIn(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = 587
    security: str = "starttls"
    verify_tls: bool = True
    username: str = ""
    password: str = ""       # empty: keep the saved one
    sender: str = ""
    to: list[str] = []
    group_minutes: int = 10
    send_resolved: bool = True
    console_url: str = ""


class AlertsIn(BaseModel):
    rules: dict[str, RuleIn]
    custom: list[CustomIn]
    email: EmailIn


def _email(b: EmailIn) -> dict:
    old = alerts.get_config()["email"]
    host = b.host.strip()
    if b.security not in ("starttls", "tls", "none") or not 1 <= b.port <= 65535:
        raise HTTPException(400, "Check the port and the kind of encryption")
    if host and not re.match(r"^[A-Za-z0-9._:-]{1,253}$", host):
        raise HTTPException(400, "The mail server is a host name or IP address")
    url = b.console_url.strip().rstrip("/")
    if url and not re.match(r"^https?://[^\s/]+$", url):
        raise HTTPException(400, "The address of this console looks like https://adac.example.com:8443")
    e = {"enabled": b.enabled, "host": host, "port": b.port, "security": b.security, "verify_tls": b.verify_tls, "username": b.username.strip(), "sender": b.sender.strip(),
         "to": list(dict.fromkeys(x.strip() for x in b.to if x.strip()))[:50], "group_minutes": max(1, min(b.group_minutes, 1440)), "send_resolved": b.send_resolved, "console_url": url}
    if b.password:
        e["password"] = crypto.encrypt(b.password)
    else:
        # the saved password only goes to the server it was entered for
        same = (old["host"].lower(), old["username"]) == (host.lower(), e["username"])
        e["password"] = old["password"] if same and e["username"] else ""
    for a in [e["sender"], *e["to"]]:
        if a and not alerts.ADDRESS.match(a):
            raise HTTPException(400, f"“{a}” isn't an email address")
    if e["enabled"] and not (host and e["sender"] and e["to"]):
        raise HTTPException(400, "To send email, enter the mail server, the sender and at least one recipient")
    if e["username"] and e["security"] == "none":
        raise HTTPException(400, "Without encryption the password would be readable on the network. Use STARTTLS or TLS, or leave the user name empty.")
    if e["enabled"] and e["username"] and not e["password"]:
        raise HTTPException(400, "Enter the password for the mail server")
    return e


@settings_router.put("")
def save(b: AlertsIn, request: Request):
    s = _admin(request)
    from .live import SOURCES
    rules = {}
    for r in alerts.RULES:
        if r[0] in b.rules:
            v = b.rules[r[0]]
            rules[r[0]] = {"bell": v.bell, "email": v.email, **({"number": max(r[7][2], min(int(v.number or r[7][1]), r[7][3]))} if r[7] else {})}
    custom = []
    for c in b.custom[:100]:
        c.name, c.text = c.name.strip()[:100], c.text.strip()[:200]
        if not c.name or not c.text.strip("* "):
            raise HTTPException(400, "Each custom alert needs a name and a text to look for")
        if c.source not in alerts.SOURCES or c.severity not in ("error", "warning", "info") or c.log not in SOURCES:
            raise HTTPException(400, f"Check “{c.name}”")
        c.id = c.id if re.fullmatch(r"[a-z0-9]{8}", c.id) and all(x["id"] != c.id for x in custom) else secrets.token_hex(4)
        custom.append(c.dict())
    e = _email(b.email)
    alerts.save_config({"rules": rules, "custom": custom, "email": e})
    alerts.recheck()
    audit(s, "settings.alerts", "", True, {"rules": rules, "custom": [c["name"] for c in custom], "email": {k: v for k, v in e.items() if k != "password"}})
    return _view()


@settings_router.post("/test-email")
def test_email(b: EmailIn, request: Request):
    s = _admin(request)
    e = _email(b)
    try:
        alerts.send(e, "[Directory Admin Center] Test", "This is a test. If you can read it, alerts from Directory Admin Center can reach you.\n")
    except ValueError as x:
        audit(s, "settings.alerts_test", e["host"], False, {"error": str(x)})
        raise HTTPException(400, str(x))
    audit(s, "settings.alerts_test", e["host"], True, {"to": e["to"]})
    return {"ok": True, "to": e["to"]}


class TryIn(BaseModel):
    source: str
    text: str


@settings_router.post("/try")
def try_rule(b: TryIn, request: Request):
    """What a custom alert would have caught lately, so its text can be checked before relying on it."""
    s = _admin(request)
    if not b.text.strip("* "):
        raise HTTPException(400, "Enter a text to look for")
    if b.source == "console":
        permissions.require(s, "audit.view")
        rows = db.query("SELECT * FROM audit WHERE ts>? ORDER BY id DESC LIMIT 5000", (time.time() - 7 * 86400,))
        hits = [f"{time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['ts']))}  {r['actor']}: {r['action']} {r['target'] or ''}" for r in rows if alerts.matches(alerts.audit_text(r), b.text)]
        return {"checked": len(rows), "count": len(hits), "sample": hits[:5], "where": "this console's log of the last 7 days"}
    if b.source == "ad":
        from . import live
        gen = sessions.ad_dep(request)
        try:
            rows = live.changes(ad=next(gen))["rows"]
        finally:
            gen.close()
        hits = [alerts.change_text(r) for r in rows if alerts.matches(alerts.change_text(r), b.text)]
        return {"checked": len(rows), "count": len(hits), "sample": hits[:5], "where": "the latest changes in the directory"}
    raise HTTPException(400, "Logs on a DC are only followed from now on, so there is nothing to try yet")
