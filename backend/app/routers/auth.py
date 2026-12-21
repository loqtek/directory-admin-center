import logging
import secrets
import threading
import time

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from .. import adutil, config, crypto, db, dcstore, linked, msgraph, permissions, sessions, totp
from ..ldapconn import AD, LdapError, connect
from .oidc import public_info as oidc_public_info

router = APIRouter(prefix="/api", tags=["auth"])
log = logging.getLogger("auth")

_fail_lock = threading.Lock()
_failures = {}
MIN_PASSWORD = 10


def ensure_first_admin():
    """First install (no DC and no local user yet): create Admin / admin. That password only allows setting
    a new one; nothing else works until then."""
    if dcstore.list_dcs() or db.query("SELECT 1 FROM local_users LIMIT 1"):
        return
    db.execute("INSERT INTO local_users(username, password_hash, role, display_name, disabled, created, must_change) "
               "VALUES(?,?,?,?,0,?,1)", ("admin", crypto.hash_password("admin"), "admin", "Admin", time.time()))
    db.audit("system", "system", "", "setup.first_admin", "admin", True)
    log.warning("=" * 70)
    log.warning("First install: sign in as Admin with the password admin and set a new password now.")
    log.warning("=" * 70)


WINDOW = 300
PER_ACCOUNT = 8    # failures per user name in the window
PER_ADDRESS = 40   # failures per client address. Higher: behind Docker's port forwarding or a proxy, everyone can share one address


def _keys(ip: str, username: str = ""):
    u = (username or "").strip().lower().split("\\")[-1]
    return [("ip", ip, PER_ADDRESS)] + ([("user", u, PER_ACCOUNT)] if u else [])


def _check_rate(ip: str, username: str = ""):
    now = time.time()
    with _fail_lock:
        if len(_failures) > 5000:  # forget stale entries
            for k in [k for k, v in _failures.items() if not v or now - v[-1] > WINDOW]:
                _failures.pop(k, None)
        for kind, key, limit in _keys(ip, username):
            fails = [t for t in _failures.get((kind, key), []) if now - t < WINDOW]
            _failures[(kind, key)] = fails
            if len(fails) >= limit:
                raise HTTPException(429, "Too many failed sign-in attempts. Try again in a few minutes.")


def _record_fail(ip: str, username: str = ""):
    with _fail_lock:
        for kind, key, _limit in _keys(ip, username):
            _failures.setdefault((kind, key), []).append(time.time())


class LoginIn(BaseModel):
    username: str
    password: str
    kind: str = "ad"
    dc_id: int | None = None


def _set_cookie(resp: Response, s: sessions.Session):
    resp.set_cookie(sessions.COOKIE, s.id, httponly=True, secure=True, samesite="strict",
                    max_age=config.SESSION_MAX_HOURS * 3600, path="/")


# People whose password was right, and who still owe a code: ticket -> what their session will be
_waiting: dict = {}
TICKET_SECONDS, TICKET_TRIES = 300, 5


def _finish(request: Request, response: Response, dc_name: str, target: str, **session):
    """The password was right. Sign in, or ask for the second step first."""
    key = session["totp_key"]
    if not totp.get(key):
        session["must_totp"] = totp.required()
        return _signed_in(request, response, dc_name, target, "password", session)
    now, ticket = time.time(), secrets.token_urlsafe(32)
    with _fail_lock:
        for k in [k for k, w in _waiting.items() if w["until"] < now]:
            _waiting.pop(k, None)
        _waiting[ticket] = {"until": now + TICKET_SECONDS, "tries": 0, "dc": dc_name, "target": target, "session": session}
    return {"totp_needed": True, "ticket": ticket}


def _signed_in(request: Request, response: Response, dc_name: str, target: str, how: str, session: dict):
    s = sessions.create(**session)
    db.audit(s.actor, s.kind, dc_name, "auth.login", target, True, {"ip": request.client.host if request.client else "?", "how": how})
    _set_cookie(response, s)
    return _me(s)


class CodeIn(BaseModel):
    ticket: str
    code: str


@router.post("/auth/totp")
def second_step(body: CodeIn, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    with _fail_lock:
        w = _waiting.get(body.ticket)
        if not w or w["until"] < time.time() or w["tries"] >= TICKET_TRIES:
            _waiting.pop(body.ticket, None)
            raise HTTPException(410, "That took too long or too many tries. Sign in again.")
        w["tries"] += 1
    key = w["session"]["totp_key"]
    _check_rate(ip, key)
    how = totp.check(key, body.code[:40])
    if not how:
        _record_fail(ip, key)
        db.audit(w["target"], w["session"]["kind"], w["dc"], "auth.login", w["target"], False, {"ip": ip, "error": "wrong code"})
        raise HTTPException(401, "That code isn't right. Use the newest one from your app; each code works once.")
    with _fail_lock:
        if _waiting.pop(body.ticket, None) is None:
            raise HTTPException(410, "Sign in again.")
    out = _signed_in(request, response, w["dc"], w["target"], "password + " + ("authenticator app" if how == "app" else "recovery code"), w["session"])
    return {**out, "recovery_left": totp.recovery_left(key)} if how == "recovery" else out


def _me(s: sessions.Session):
    dc = dcstore.get_dc(s.dc_id) if s.dc_id else None
    return {
        "username": s.username, "display_name": s.display_name, "kind": s.kind, "role": s.role,
        "dn": s.dn, "upn": s.upn, "csrf": s.csrf, "dc": dcstore.public(dc) if dc else None,
        "idle_minutes": config.SESSION_IDLE_MINUTES,
        "service_account": bool(sessions.service_account()),
        "role_name": permissions.role_name(s.role) if s.kind != "ad" else "Domain account",
        "permissions": sorted(permissions.perms_for(s)),
        "must_change_password": s.must_change,
        "must_setup_totp": s.must_totp,
        "totp": bool(totp.get(s.totp_key)),
        "needs_setup": not dcstore.list_dcs(),
        "m365": msgraph.enabled() and permissions.has(s, "m365.manage"),
        "linked": sorted(linked.available(s)),
    }


def _allowed_admin_sids(ad: AD):
    dsid = ad.info["domain_sid"]
    allowed = {"S-1-5-32-544"}
    if dsid:
        allowed |= {dsid + "-512", dsid + "-519"}
    # forest-root Enterprise Admins when signed in to a child domain
    if ad.info.get("root_nc") and ad.info["root_nc"] != ad.base:
        root = ad.get(ad.info["root_nc"], ["objectSid"])
        rsid = adutil.first(root, "objectSid") if root else None
        if rsid:
            allowed.add(rsid + "-519")
    extra = list(config.EXTRA_ADMIN_GROUPS) + list(db.get_setting("extra_admin_groups", []) or [])
    for g in extra:
        filt = (f"(distinguishedName={adutil.escape_filter(g)})" if "=" in g
                else f"(&(objectClass=group)(|(cn={adutil.escape_filter(g)})(sAMAccountName={adutil.escape_filter(g)})))")
        for e in ad.search(ad.base, filt, attrs=["objectSid"], limit=1):
            sid = adutil.first(e, "objectSid")
            if sid:
                allowed.add(sid)
    return allowed


@router.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response):
    ip = request.client.host if request.client else "?"
    who = body.username.split("@")[0]
    _check_rate(ip, who)
    if body.kind == "local":
        rows = db.query("SELECT * FROM local_users WHERE username=?", (body.username.strip().lower(),))
        if rows:
            good = crypto.verify_password(body.password, rows[0]["password_hash"])
        else:
            crypto.burn_password_check(body.password)
            good = False
        if not good or rows[0]["disabled"]:
            _record_fail(ip, who)
            db.audit(body.username[:200], "local", "", "auth.login", body.username[:200], False, {"ip": ip})
            raise HTTPException(401, "Invalid username or password")
        u = rows[0]
        if crypto.needs_rehash(u["password_hash"]):
            db.execute("UPDATE local_users SET password_hash=? WHERE username=?", (crypto.hash_password(body.password), u["username"]))
        dc = dcstore.get_dc(body.dc_id) if body.dc_id else sessions.service_account_dc()
        return _finish(request, response, dc["name"] if dc else "", u["username"], kind="local", username=u["username"], display_name=u["display_name"] or u["username"],
                       role=u["role"], dc_id=dc["id"] if dc else 0, must_change=bool(u["must_change"]), totp_key=f"local:{u['username']}")

    # ---- Active Directory sign-in: bind as the user, then require admin group membership
    chosen = None
    if body.dc_id and db.get_setting("signin_picker", "options") != "hidden":
        chosen = dcstore.get_dc(body.dc_id)
        if chosen and not chosen.get("enabled", True):
            chosen = None
    routed = dcstore.dc_for_username(body.username) if db.get_setting("signin_route_by_upn", True) else None
    if chosen and routed and chosen.get("domain", "").lower() != routed.get("domain", "").lower():
        chosen = None  # an explicit user@domain / DOMAIN\user beats a (remembered) DC of another domain
    primary = chosen or routed or dcstore.default_dc()
    if not primary:
        raise HTTPException(409, "No domain controllers are configured yet")
    candidates = [primary] + [d for d in dcstore.list_dcs(False)
                              if d["id"] != primary["id"] and d.get("domain", "").lower() == primary.get("domain", "").lower()]
    conn, dc, last = None, None, None
    for cand in candidates:
        try:
            conn = connect(cand, body.username, body.password)
            dc = cand
            break
        except LdapError as e:
            last = e
            if e.status == 401:
                break
    if conn is None:
        if last and last.status == 401:
            _record_fail(ip, who)
        db.audit(body.username, "ad", primary.get("name"), "auth.login", body.username, False,
                 {"ip": ip, "error": last.message if last else ""})
        raise HTTPException(last.status if last else 503, last.message if last else "Sign-in failed")

    ad = AD(conn, dc)
    try:
        bind = conn.user
        sam = bind.split("@")[0].split("\\")[-1]
        filt = (f"(&(objectCategory=person)(objectClass=user)(|(userPrincipalName={adutil.escape_filter(bind)})"
                f"(sAMAccountName={adutil.escape_filter(sam)})))")
        users = ad.search(ad.base, filt, attrs=["distinguishedName", "displayName", "userPrincipalName",
                                                  "sAMAccountName", "objectSid"], limit=2)
        if not users:
            raise HTTPException(403, "Signed in, but your user object could not be found in the directory")
        user = users[0]
        tg = ad.get(user["dn"], ["tokenGroups"]) or {"attributes": {}}
        sids = set(tg["attributes"].get("tokenGroups", []))
        allowed = _allowed_admin_sids(ad)
        if not sids & allowed:
            _record_fail(ip, who)
            db.audit(bind, "ad", dc["name"], "auth.login", bind, False, {"ip": ip, "error": "not an admin"})
            raise HTTPException(403, "Access denied: you must be a member of Domain Admins (or an allowed admin group)")
        try:  # keep the domain's extra sign-in suffixes current, for routing user@suffix at the next sign-in
            from .domain import upn_suffixes
            upn_suffixes(ad)
        except Exception:  # noqa: BLE001 - never block a sign-in on this
            pass
        upn = adutil.first(user, "userPrincipalName") or f"{adutil.first(user, 'sAMAccountName')}@{ad.info['domain']}"
        session = dict(kind="ad", username=adutil.first(user, "sAMAccountName", sam),
                       display_name=adutil.first(user, "displayName") or sam, role="admin",
                       dc_id=dc["id"], sealed=crypto.seal(body.password), dn=user["dn"], upn=upn, totp_key=f"ad:{adutil.first(user, 'objectSid')}")
    finally:
        ad.close()
    return _finish(request, response, dc["name"], session["dn"], **session)


# ------------------------------------------------------------------ setting up two-step sign-in
def _own(request: Request) -> sessions.Session:
    s = sessions.get(request)
    if not s.totp_key:
        raise HTTPException(400, "You signed in with single sign-on. Two-step sign-in is up to that provider.")
    return s


def _own_password(s: sessions.Session, request: Request, password: str):
    """An unlocked browser isn't enough to change how someone signs in."""
    ip = request.client.host if request.client else "?"
    _check_rate(ip, s.username)
    if s.kind == "ad":
        good = secrets.compare_digest(s.password().encode(), password.encode())
    else:
        rows = db.query("SELECT password_hash FROM local_users WHERE username=?", (s.username,))
        good = bool(rows) and crypto.verify_password(password, rows[0]["password_hash"])
    if not good:
        _record_fail(ip, s.username)
        raise HTTPException(400, "That isn't your password")


class OwnIn(BaseModel):
    password: str = ""


@router.get("/auth/totp")
def totp_status(request: Request):
    s = _own(request)
    return {"on": bool(totp.get(s.totp_key)), "recovery_left": totp.recovery_left(s.totp_key), "required": totp.required()}


@router.post("/auth/totp/setup")
def totp_setup(body: OwnIn, request: Request):
    """A new secret to scan. Nothing changes until a code from it is confirmed."""
    s = _own(request)
    if not s.must_totp:  # someone who has to set it up typed their password a moment ago
        _own_password(s, request, body.password)
    s.totp_new = totp.new_secret()
    link = totp.uri(s.totp_new, s.upn or s.username)
    return {"secret": s.totp_new, "uri": link, "qr": totp.qr(link)}


class ConfirmIn(BaseModel):
    code: str


@router.post("/auth/totp/enable")
def totp_enable(body: ConfirmIn, request: Request):
    s = _own(request)
    if not s.totp_new:
        raise HTTPException(409, "Start again: there is no new code to confirm")
    counter = totp.matching_counter(s.totp_new, "".join(body.code.split()))
    if counter is None:
        raise HTTPException(400, "That code isn't right. If it keeps failing, check that the clocks of your phone and of this server are correct.")
    codes = totp.enable(s.totp_key, s.upn or s.username, s.totp_new, counter)
    s.totp_new, s.must_totp = "", False
    sessions.destroy_user(s.username, kind=s.kind, keep=s.id)  # anyone signed in with just the password has to come back with a code
    db.audit(s.actor, s.kind, "", "auth.totp_enable", s.upn or s.username, True)
    return {**_me(s), "recovery_codes": codes}


@router.post("/auth/totp/recovery")
def totp_recovery(body: OwnIn, request: Request):
    s = _own(request)
    _own_password(s, request, body.password)
    if not totp.get(s.totp_key):
        raise HTTPException(409, "Two-step sign-in isn't on")
    codes = totp.new_recovery(s.totp_key)
    db.audit(s.actor, s.kind, "", "auth.totp_recovery", s.upn or s.username, True)
    return {"recovery_codes": codes}


@router.post("/auth/totp/disable")
def totp_off(body: OwnIn, request: Request):
    s = _own(request)
    if totp.required():
        raise HTTPException(403, "Two-step sign-in is required here. To move to another phone, set it up again.")
    _own_password(s, request, body.password)
    totp.disable(s.totp_key)
    db.audit(s.actor, s.kind, "", "auth.totp_disable", s.upn or s.username, True)
    return _me(s)


class PasswordIn(BaseModel):
    current: str
    new: str


@router.post("/auth/password")
def change_password(body: PasswordIn, request: Request):
    """Change the signed-in local user's own password."""
    s = sessions.get(request)
    if s.kind != "local":
        raise HTTPException(400, "Only local accounts have a password here")
    ip = request.client.host if request.client else "?"
    _check_rate(ip, s.username)
    rows = db.query("SELECT * FROM local_users WHERE username=?", (s.username,))
    if not rows or rows[0]["disabled"] or not crypto.verify_password(body.current, rows[0]["password_hash"]):
        _record_fail(ip, s.username)
        raise HTTPException(400, "The current password is wrong")
    if len(body.new) < MIN_PASSWORD:
        raise HTTPException(400, f"Use at least {MIN_PASSWORD} characters")
    if body.new == body.current or s.username.lower() in body.new.lower():
        raise HTTPException(400, "Choose a password that's different from the old one and doesn't contain the username")
    db.execute("UPDATE local_users SET password_hash=?, must_change=0 WHERE username=?", (crypto.hash_password(body.new), s.username))
    s.must_change = False
    sessions.destroy_user(s.username, keep=s.id)
    db.audit(s.actor, "local", "", "auth.password_change", s.username, True, {"ip": ip})
    return _me(s)


@router.post("/auth/logout")
def logout(request: Request, response: Response):
    sid = request.cookies.get(sessions.COOKIE)
    if sid:
        sessions.destroy(sid)
    response.delete_cookie(sessions.COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
def me(request: Request):
    return _me(sessions.get(request))


class SwitchDC(BaseModel):
    dc_id: int


@router.post("/auth/dc")
def switch_dc(body: SwitchDC, request: Request):
    s = sessions.get(request)
    dc = dcstore.get_dc(body.dc_id)
    if not dc:
        raise HTTPException(404, "Unknown DC")
    old = s.dc_id
    s.dc_id = dc["id"]
    try:
        ad = sessions.open_ad(s)
        ad.close()
    except LdapError as e:
        s.dc_id = old
        raise HTTPException(e.status, e.message)
    return _me(s)


# --------------------------------------------------------------- public info / setup
@router.get("/public/info")
def public_info():
    picker = db.get_setting("signin_picker", "options")
    default = dcstore.default_dc()
    return {
        "needs_setup": not dcstore.list_dcs(),
        "first_login": not dcstore.list_dcs() and bool(db.query("SELECT 1 FROM local_users WHERE username='admin' AND must_change=1")),
        "dcs": [] if picker == "hidden" else
               [{"id": d["id"], "name": d["name"], "domain": d["domain"], "default": d.get("default")}
                for d in dcstore.list_dcs(False)],
        "default_dc": {"id": default["id"], "name": default["name"], "domain": default["domain"]} if default else None,
        "picker": picker,
        "route_by_upn": db.get_setting("signin_route_by_upn", True),
        "oidc": oidc_public_info(),
        "local_login": bool(db.query("SELECT 1 FROM local_users WHERE disabled=0 LIMIT 1")),
    }
