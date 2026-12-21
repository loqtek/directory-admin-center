"""Server-side sessions. Credentials are kept only in memory, encrypted with a
per-process key, so every LDAP operation can bind as the signed-in user."""
import secrets
import threading
import time
from dataclasses import dataclass, field

from fastapi import HTTPException, Request

from . import config, crypto, db, dcstore
from .ldapconn import AD, DCUnreachable, LdapError, connect

COOKIE = "dac_session"
_lock = threading.Lock()
_sessions = {}


@dataclass
class Session:
    id: str
    kind: str  # "ad" | "local" | "oidc"
    username: str  # what the user typed / canonical
    display_name: str
    role: str  # admin | operator | readonly
    dc_id: int
    sealed: bytes = b""
    dn: str = ""
    upn: str = ""
    must_change: bool = False  # local user who has to set a new password before doing anything else
    totp_key: str = ""          # whose two-step sign-in this is (see totp.py); empty for single sign-on
    must_totp: bool = False    # two-step sign-in is required, and still has to be set up
    totp_new: str = ""          # a secret that was shown, but not confirmed with a code yet
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    @property
    def actor(self) -> str:
        if self.kind == "ad":
            return self.upn or self.username
        return f"{self.kind}:{self.username}"

    def password(self) -> str:
        return crypto.unseal(self.sealed) if self.sealed else ""


def create(**kw) -> Session:
    s = Session(id=secrets.token_urlsafe(32), **kw)
    with _lock:
        _sessions[s.id] = s
    return s


def destroy_user(username: str, kind: str = "local", keep: str = ""):
    """Sign a user out everywhere (e.g. after a password change), except the session `keep`."""
    with _lock:
        for k in [k for k, s in _sessions.items() if s.kind == kind and s.username == username and k != keep]:
            _sessions.pop(k, None)


def destroy(sid: str):
    with _lock:
        _sessions.pop(sid, None)


def _expired(s: Session) -> bool:
    now = time.time()
    return (now - s.last_seen > config.SESSION_IDLE_MINUTES * 60
            or now - s.created > config.SESSION_MAX_HOURS * 3600)


def purge():
    with _lock:
        for k in [k for k, s in _sessions.items() if _expired(s)]:
            _sessions.pop(k, None)


def get(request: Request) -> Session:
    sid = request.cookies.get(COOKIE)
    if not sid:
        raise HTTPException(401, "Not signed in")
    with _lock:
        s = _sessions.get(sid)
    if not s or _expired(s):
        destroy(sid or "")
        raise HTTPException(401, "Session expired")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        if not secrets.compare_digest(request.headers.get("x-csrf-token", "").encode(), s.csrf.encode()):
            raise HTTPException(403, "CSRF token missing or invalid")
    if s.must_change and request.url.path not in ("/api/auth/me", "/api/auth/password"):
        raise HTTPException(403, "Set a new password first")
    if s.must_totp and request.url.path not in ("/api/auth/me", "/api/auth/password", "/api/auth/totp/setup", "/api/auth/totp/enable"):
        raise HTTPException(403, "Set up two-step sign-in first")
    from . import permissions
    permissions.check(s, request.method, request.url.path)
    if request.headers.get("x-background") != "1":  # a page refreshing itself isn't someone being there
        s.last_seen = time.time()
    return s


def require_admin(s: Session):
    from . import permissions
    if not permissions.has(s, "settings.manage"):
        raise HTTPException(403, "Administrator role required")


def service_account():
    sa = db.get_setting("service_account") or {}
    if not sa.get("username"):
        return None
    sa = dict(sa)
    sa["password"] = crypto.decrypt(sa.get("password", ""))
    return sa


def service_account_dc():
    """The DC to use for sessions that act through the service account (local and SSO users):
    one of the service account's own domain when several domains are configured."""
    sa = service_account()
    if sa:
        d = dcstore.dc_for_username(sa["username"])
        if d:
            return d
    return dcstore.default_dc()


def _candidates(s: Session):
    """Preferred DC first, then the other DCs of the same domain (failover)."""
    preferred = dcstore.get_dc(s.dc_id) if s.dc_id else None
    all_dcs = dcstore.list_dcs(False)
    if preferred is None:
        preferred = dcstore.default_dc()
    if preferred is None:
        return []
    out = [preferred]
    for d in all_dcs:
        if d["id"] != preferred["id"] and (d.get("domain") or "").lower() == (preferred.get("domain") or "").lower():
            out.append(d)
    return out


def open_ad(s: Session) -> AD:
    if s.kind == "ad":
        user, pw = (s.upn or s.username), s.password()
    else:
        sa = service_account()
        if not sa:
            raise LdapError("No service account configured - local users cannot manage AD", status=409)
        user, pw = sa["username"], sa["password"]
    last_err = None
    for dc in _candidates(s):
        try:
            conn = connect(dc, user, pw)
            if dc["id"] != s.dc_id:
                s.dc_id = dc["id"]  # failover: stick to the DC that answered
            ad = AD(conn, dc, actor=s.actor, actor_type=s.kind)
            ad.session = s
            return ad
        except DCUnreachable as e:
            last_err = e
            continue
    if last_err:
        raise last_err
    raise LdapError("No domain controllers configured", status=409)


def open_ad_on(s: Session, dc: dict) -> AD:
    """Bind to one specific DC with the session's credentials (no failover)."""
    if s.kind == "ad":
        user, pw = (s.upn or s.username), s.password()
    else:
        sa = service_account()
        if not sa:
            raise LdapError("No service account configured - local users cannot manage AD", status=409)
        user, pw = sa["username"], sa["password"]
    ad = AD(connect(dc, user, pw), dc, actor=s.actor, actor_type=s.kind)
    ad.session = s
    return ad


def ad_dep(request: Request):
    """FastAPI dependency: yields a bound AD connection for the session user."""
    s = get(request)
    ad = open_ad(s)
    ad.session = s
    try:
        yield ad
    finally:
        ad.close()


def audit(ad_or_session, action: str, target: str = "", success: bool = True, details=None):
    if isinstance(ad_or_session, AD):
        s = getattr(ad_or_session, "session", None)
        actor = s.actor if s else ad_or_session.actor
        actor_type = s.kind if s else ad_or_session.actor_type
        dc = ad_or_session.dc.get("name")
    else:
        s = ad_or_session
        actor, actor_type = s.actor, s.kind
        dc_obj = dcstore.get_dc(s.dc_id) if s.dc_id else None
        dc = dc_obj.get("name") if dc_obj else ""
    if actor_type != "ad":
        sa = service_account()
        if sa:
            details = dict(details or {})
            details["via_service_account"] = sa["username"]
    db.audit(actor, actor_type, dc, action, target, success, details)
