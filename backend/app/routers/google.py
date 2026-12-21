"""Google Workspace: create and manage accounts next to the ones in AD, through the Admin SDK Directory API.

Signs in as a service account that acts for one Workspace administrator (domain-wide delegation), with exactly the
scopes below. A new account gets a Gmail mailbox by itself when the organization has licences for it. Only Google's
fixed addresses are contacted, and only once a key has been entered.
"""
import json
import re
import threading
import time
import urllib.parse

import jwt
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from .. import crypto, db
from ..msgraph import GraphError, _send
from ..sessions import audit
from .mailaccounts import MailAccount, account_routes, admin, check_address

LABEL, PERM = "Google", "google.manage"
TOKEN_URL = "https://oauth2.googleapis.com/token"
API = "https://admin.googleapis.com/admin/directory/v1/"
SCOPES = ["https://www.googleapis.com/auth/admin.directory.user", "https://www.googleapis.com/auth/admin.directory.domain.readonly",
          "https://www.googleapis.com/auth/admin.directory.orgunit.readonly"]
DEFAULTS = {"enabled": False, "admin": "", "client_email": "", "client_id": "", "key_id": "", "key": ""}
ID = re.compile(r"^\d{5,30}$")

_token: dict = {}
_cache: dict = {}
_lock = threading.Lock()


def get_config() -> dict:
    return {**DEFAULTS, **(db.get_setting("google") or {})}


def enabled() -> bool:
    return bool(get_config()["enabled"])


def _save(cfg):
    db.set_setting("google", {k: cfg[k] for k in DEFAULTS})
    with _lock:
        _token.clear()
        _cache.clear()


# ------------------------------------------------------------------ sign-in and requests
def _sign_in(cfg, fresh=False) -> str:
    with _lock:
        if not fresh and _token.get("until", 0) > time.time() + 120:
            return _token["value"]
    pem = crypto.decrypt(cfg["key"]) if cfg["key"] else ""
    if not pem or not cfg["admin"]:
        raise GraphError("Enter the service account's key file and the administrator it acts for first", 400)
    now = int(time.time())
    try:
        assertion = jwt.encode({"iss": cfg["client_email"], "sub": cfg["admin"], "scope": " ".join(SCOPES), "aud": TOKEN_URL, "iat": now - 30, "exp": now + 1800},
                               pem, algorithm="RS256", headers={"kid": cfg["key_id"]} if cfg["key_id"] else None)
    except Exception:  # noqa: BLE001 - whatever is wrong with the key
        raise GraphError("The private key in the key file can't be used", 400)
    status, _, body = _send("POST", TOKEN_URL, urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": assertion}).encode(),
                            {"Content-Type": "application/x-www-form-urlencoded"})
    token = (body or {}).get("access_token") if status == 200 else None
    if not token:
        code, desc = str((body or {}).get("error") or f"HTTP {status}"), str((body or {}).get("error_description") or "")
        hint = {
            "unauthorized_client": "The service account isn't allowed to act for people in your organization yet. In the Admin console, add its client ID with all the scopes shown "
                                   "in step 2. After that it can take minutes, sometimes up to a day.",
            "access_denied": "The scopes in the Admin console don't match the ones shown in step 2.",
        }.get(code)
        if code == "invalid_grant":
            hint = ("The clock of this server is wrong" if "short-lived" in desc or "iat" in desc else
                    "The key was deleted at Google. Create a new one." if "signature" in desc.lower() or "account not found" in desc.lower() else
                    f"Google doesn't know the administrator {cfg['admin']}")
        raise GraphError("Google refused the sign-in: " + (hint or desc or code), 409, code)
    with _lock:
        _token.update(value=token, until=time.time() + int(body.get("expires_in") or 3600))
    return token


def _call(method: str, path: str, params=None, body=None, cfg=None):
    cfg = cfg or get_config()
    url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
    status = 0
    for attempt in range(4):
        token = _sign_in(cfg, fresh=status == 401)
        status, hdrs, out = _send(method, url, json.dumps(body).encode() if body is not None else None,
                                  {"Authorization": "Bearer " + token, **({"Content-Type": "application/json"} if body is not None else {})})
        if status < 300:
            return out or {}
        err = (out or {}).get("error") if isinstance(out, dict) else None
        err = err if isinstance(err, dict) else {}
        reason = ((err.get("errors") or [{}])[0] or {}).get("reason") or ""
        if status == 401 and attempt == 0:
            continue
        if (status == 429 or reason in ("quotaExceeded", "rateLimitExceeded", "userRateLimitExceeded") or (status >= 500 and method == "GET")) and attempt < 3:
            time.sleep(1 + attempt * 2)
            continue
        break
    msg = str(err.get("message") or f"HTTP {status}")[:400]
    if status == 403:
        msg = f"Google doesn't allow this: {msg}. Check that {cfg['admin']} may manage users in the Admin console, and that the scopes in step 2 were all added."
    elif status == 404:
        msg = f"Not found at Google: {msg}"
    elif status == 409:
        msg = "This address is already in use at Google (by an account, an alias or a group)"
    elif status == 412:
        msg = f"Google refused: {msg}. The usual reason is that there are no licences left."
    else:
        msg = f"Google: {msg}"
    raise GraphError(msg, status if 400 <= status < 500 else 502, reason)


def _cached(what: str, fn, seconds=120):
    with _lock:
        hit = _cache.get(what)
    if hit and time.time() - hit[0] < seconds:
        return hit[1]
    val = fn()
    with _lock:
        _cache[what] = (time.time(), val)
    return val


# ------------------------------------------------------------------ provider (see linked.py)
def _domains(cfg=None) -> list:
    rows = _call("GET", "customer/my_customer/domains", cfg=cfg).get("domains") or []
    return sorted(({"name": d["domainName"].lower(), "default": bool(d.get("isPrimary"))} for d in rows if d.get("verified", True) and d.get("domainName")),
                  key=lambda d: (not d["default"], d["name"]))


def options() -> dict:
    domains = _cached("domains", _domains)
    units = _cached("units", lambda: ["/"] + sorted(u["orgUnitPath"] for u in _call("GET", "customer/my_customer/orgunits", {"type": "ALL"}).get("organizationUnits") or [] if u.get("orgUnitPath")))
    return {"name": domains[0]["name"] if domains else "", "domains": domains, "org_units": units, "create": True, "must_change": True, "linked": False}


def _view(u: dict) -> dict:
    n = u.get("name") or {}
    org = next((o for o in u.get("organizations") or [] if o.get("primary")), (u.get("organizations") or [{}])[0])
    return {"id": u["id"], "address": u.get("primaryEmail") or "", "displayName": n.get("displayName") or n.get("fullName") or f"{n.get('givenName', '')} {n.get('familyName', '')}".strip(),
            "givenName": n.get("givenName") or "", "surname": n.get("familyName") or "", "jobTitle": org.get("title") or "", "department": org.get("department") or "",
            "org_unit": u.get("orgUnitPath") or "/", "enabled": not u.get("suspended") and not u.get("archived"), "admin": bool(u.get("isAdmin")), "created": u.get("creationTime") or "",
            "mailbox": bool(u.get("isMailboxSetup")), "password": True}


def _uid(v: str) -> str:
    if not ID.match(v or ""):
        raise HTTPException(400, "Bad account ID")
    return v


def get(uid: str) -> dict:
    return _view(_call("GET", "users/" + _uid(uid)))


def find(addresses: list) -> list:
    seen, out = set(), []
    for a in addresses:
        try:
            u = _view(_call("GET", "users/" + urllib.parse.quote(a, safe="@")))
        except GraphError as e:
            if e.status_code in (400, 403, 404) and not e.message.startswith("Google refused the sign-in"):  # another domain's address gives 403
                continue
            raise
        if u["id"] not in seen:
            seen.add(u["id"])
            out.append(u)
    return out


def search(q: str):
    base = {"customer": "my_customer", "maxResults": "200", "orderBy": "EMAIL"}
    word = re.sub(r"[^\w@.+\- ]", "", q).split(" ")[0]
    if not word:
        if q:
            return [], False
        page = _call("GET", "users", base)
        rows, more = list(page.get("users") or []), page.get("nextPageToken")
        while more and len(rows) < 500:
            page = _call("GET", "users", {**base, "pageToken": more})
            rows, more = rows + (page.get("users") or []), page.get("nextPageToken")
        return [_view(u) for u in rows], bool(more)
    found, more = {}, False     # Google combines conditions with AND only, so each field is asked separately
    for f in ("email", "givenName", "familyName"):
        page = _call("GET", "users", {**base, "query": f"{f}:{word}*"})
        more = more or bool(page.get("nextPageToken"))
        found.update({u["id"]: u for u in page.get("users") or []})
    rows = [_view(u) for u in found.values()]
    words = [w.lower() for w in q.split()]
    return sorted((u for u in rows if all(w in f"{u['displayName']} {u['address']}".lower() for w in words)), key=lambda u: u["displayName"].lower()), more


def _password_ok(pw: str):
    if pw and not (8 <= len(pw) <= 100 and pw.isascii()):
        raise GraphError("Google takes passwords of 8 to 100 characters without accents or other special letters", 400)


def preflight(a: MailAccount, with_ad: bool) -> list:
    o = options()
    a.address = check_address(a.address, [d["name"] for d in o["domains"]], "a verified domain of this Google organization")
    if not a.givenName.strip() or not a.surname.strip():
        raise GraphError("Google needs a first name and a last name", 400)
    if len(a.givenName) > 60 or len(a.surname) > 60:
        raise GraphError("Google takes names of at most 60 characters", 400)
    _password_ok(a.password)
    if a.org_unit and a.org_unit not in o["org_units"]:
        raise GraphError(f"The organizational unit “{a.org_unit}” doesn't exist at Google", 400)
    try:
        _call("GET", "users/" + urllib.parse.quote(a.address, safe="@"))
    except GraphError as e:
        if e.status_code == 404:
            return []
        raise
    raise GraphError(f"{a.address} already exists at Google", 409)


def create_account(a: MailAccount) -> dict:
    _password_ok(a.password)
    generated = None if a.password else crypto.generate_password()
    body = {"primaryEmail": a.address, "name": {"givenName": a.givenName.strip(), "familyName": a.surname.strip(), **({"displayName": a.displayName[:256]} if a.displayName else {})},
            "password": a.password or generated, "changePasswordAtNextLogin": a.must_change, "suspended": not a.enabled, "orgUnitPath": a.org_unit or "/"}
    if a.jobTitle or a.department:
        body["organizations"] = [{"title": a.jobTitle, "department": a.department, "primary": True}]
    u = _call("POST", "users", body=body)
    return {"ok": True, "id": u["id"], "address": a.address, "password": generated, "warnings": []}


def edit(u: dict, c: dict):
    body: dict = {}
    if "givenName" in c or "surname" in c:
        if not c.get("givenName", u["givenName"]) or not c.get("surname", u["surname"]):
            raise GraphError("Google needs a first name and a last name", 400)
    names = {g: c[k] for k, g in (("givenName", "givenName"), ("surname", "familyName"), ("displayName", "displayName")) if k in c}
    if names:
        body["name"] = names
    if "org_unit" in c:
        body["orgUnitPath"] = c["org_unit"] or "/"
    if "jobTitle" in c or "department" in c:  # the list is replaced as a whole, so keep the other entries
        orgs = _call("GET", "users/" + u["id"]).get("organizations") or []
        cur = next((o for o in orgs if o.get("primary")), None)
        if cur is None:
            cur = {"primary": True}
            orgs.append(cur)
        cur.update(title=c.get("jobTitle", u["jobTitle"]), department=c.get("department", u["department"]))
        body["organizations"] = orgs
    _call("PATCH", "users/" + u["id"], body=body)


def set_password(uid: str, password: str, must_change: bool):
    _password_ok(password)
    _call("PATCH", "users/" + _uid(uid), body={"password": password, "changePasswordAtNextLogin": must_change})


def set_blocked(uid: str, blocked: bool):
    _call("PATCH", "users/" + _uid(uid), body={"suspended": blocked})


# ------------------------------------------------------------------ connection
settings_router = APIRouter(prefix="/api/settings/google", tags=["Google"])


def _settings():
    cfg = get_config()
    return {**{k: cfg[k] for k in ("enabled", "admin", "client_email", "client_id")}, "has_key": bool(cfg["key"]), "scopes": SCOPES}


@settings_router.get("")
def get_settings(request: Request):
    admin(request)
    return _settings()


class ConnectIn(BaseModel):
    admin: str = ""
    key_file: str = ""      # the JSON file from Google; empty: keep the saved one


@settings_router.put("")
def save(b: ConnectIn, request: Request):
    """Store the key and the administrator. The key's client ID is what has to be entered in the Admin console."""
    s = admin(request)
    cfg = get_config()
    who = b.admin.strip().lower()
    if who and not re.match(r"^[^@\s]+@[a-z0-9.-]+$", who):
        raise HTTPException(400, "The administrator is an email address in your Google organization")
    if b.key_file.strip():
        try:
            k = json.loads(b.key_file)
            if k.get("type") != "service_account":
                raise ValueError
            mail, pem, cid = k["client_email"], k["private_key"], str(k["client_id"])
            if not mail.endswith(".gserviceaccount.com") or not cid.isdigit() or "PRIVATE KEY" not in pem:
                raise ValueError
        except (ValueError, KeyError, TypeError, AttributeError):
            raise HTTPException(400, "That isn't the key file of a service account. In the Google Cloud console: the service account > Keys > Add key > JSON.")
        cfg.update(client_email=mail, client_id=cid, key_id=str(k.get("private_key_id") or ""), key=crypto.encrypt(pem), enabled=False)
    if who != cfg["admin"]:
        cfg.update(admin=who, enabled=False)
    _save(cfg)
    audit(s, "google.settings", cfg["client_email"], True, {"admin": who, "key_changed": bool(b.key_file.strip())})
    return _settings()


@settings_router.post("/connect")
def connect(request: Request):
    s = admin(request)
    cfg = get_config()
    _save(cfg)
    try:
        _sign_in(cfg, fresh=True)
        domains = _domains(cfg)
        _call("GET", "users", {"customer": "my_customer", "maxResults": "1"}, cfg=cfg)
        _call("GET", "customer/my_customer/orgunits", {"type": "ALL"}, cfg=cfg)
        me = _call("GET", "users/" + urllib.parse.quote(cfg["admin"], safe="@"), cfg=cfg)
    except GraphError as e:
        audit(s, "google.connect", cfg["client_email"], False, {"error": e.message})
        raise
    cfg["enabled"] = True
    _save(cfg)
    audit(s, "google.connect", cfg["client_email"], True, {"domains": [d["name"] for d in domains]})
    return {"connected": True, "name": domains[0]["name"] if domains else "", "super_admin": bool(me.get("isAdmin"))}


@settings_router.post("/disconnect")
def disconnect(request: Request):
    s = admin(request)
    who = get_config()["client_email"]
    _save(dict(DEFAULTS))
    audit(s, "google.disconnect", who, True)
    return _settings()


import sys  # noqa: E402
router = account_routes("google", sys.modules[__name__])
