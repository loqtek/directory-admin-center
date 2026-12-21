"""Stalwart mail server: mailboxes for AD users, through Stalwart's JMAP management interface (version 1.x).

Two ways to work, decided by how Stalwart itself is set up:
- linked: Stalwart asks AD (LDAP) who people are and whether their password is right. There's one password, and the
  mailbox appears at the first sign-in or email. Creating "both" means giving the AD user an email address.
- separate: Stalwart keeps its own accounts and passwords, and this console creates them.

The console has its own account there: an ordinary one that may also manage accounts, which owns the API key it uses.
An ordinary account's key can't touch administrators or read anyone's mail; a key of the administrator could make
itself all-powerful. Connecting and linking need a Stalwart administrator once; those credentials aren't stored.
"""
import base64
import json
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import adutil, crypto, db, dcstore
from ..ldapconn import AD, LdapError, connect as ldap_connect
from ..msgraph import GraphError, _NoRedirect
from ..sessions import ad_dep, audit
from .mailaccounts import MailAccount, account_routes, admin, check_address
from .objects import NewUser, create_user

LABEL, PERM = "Mail server", "stalwart.manage"
DEFAULTS = {"enabled": False, "url": "", "verify_tls": True, "key": ""}
KEY_NAME = "Directory Admin Center"
SERVICE = "directory-admin-center"
KEY_PERMS = ["sysAccountGet", "sysAccountQuery", "sysAccountCreate", "sysAccountUpdate", "sysDomainGet", "sysDomainQuery", "sysAuthenticationGet"]
BLOCK = ("authenticate", "emailSend")       # mail keeps arriving, as with Google and Microsoft
DIR_NAME = "Active Directory (Directory Admin Center)"
BIND_USER = "svc-stalwart"
ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
USES_AD = "The mail server checks passwords against AD, so resetting the AD password is enough"

_cache: dict = {}
_lock = threading.Lock()


def get_config() -> dict:
    return {**DEFAULTS, **(db.get_setting("stalwart") or {})}


def enabled() -> bool:
    return bool(get_config()["enabled"])


def _save(cfg):
    db.set_setting("stalwart", {k: cfg[k] for k in DEFAULTS})
    _forget()


def _forget():
    with _lock:
        _cache.clear()


# ------------------------------------------------------------------ JMAP
def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _http(cfg, auth: str, method: str, path: str, body=None):
    ctx = ssl.create_default_context()
    if cfg["verify_tls"]:
        roots = "\n".join(d["cert"] for d in db.doc_list("pki_cas") if d["kind"] == "root")
        if roots.strip():
            ctx.load_verify_locations(cadata=roots)
    else:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    req = urllib.request.Request(cfg["url"] + path, data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Authorization": auth, "Accept": "application/json", **({"Content-Type": "application/json"} if body is not None else {})})
    try:
        with urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=ctx)).open(req, timeout=20) as r:
            status, raw = r.status, r.read(20_000_000)
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read(100_000)
    except (urllib.error.URLError, OSError) as e:
        why = getattr(e, "reason", e)
        if isinstance(why, ssl.SSLCertVerificationError):
            raise GraphError(f"The mail server's certificate isn't trusted: {why.verify_message}. If it comes from your own CA, import that under Certificates, or turn off the check.", 502)
        raise GraphError(f"Can't reach the mail server at {cfg['url']}: {why}", 502)
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, None


def _key_auth(cfg) -> str:
    return "Bearer " + crypto.decrypt(cfg["key"] or "")


def _jmap(name: str, args: dict, cfg=None, auth=None) -> dict:
    cfg = cfg or get_config()
    status, out = _http(cfg, auth or _key_auth(cfg), "POST", "/jmap", {"using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"], "methodCalls": [[name, args, "0"]]})
    if status in (401, 403):
        raise GraphError("The mail server refused the sign-in" + (". Its key was removed or has expired; connect it again in Settings." if not auth else ""), 409, "auth")
    try:
        kind, res, _ = out["methodResponses"][0]
    except (TypeError, KeyError, IndexError, ValueError):
        raise GraphError(f"Unexpected answer from {cfg['url']} (HTTP {status}). It needs Stalwart 1.0 or later.")
    if kind == "error":
        if res.get("type") == "forbidden":
            raise GraphError("The mail server's key isn't allowed to do this", 403, "forbidden")
        raise GraphError(f"Mail server: {res.get('description') or res.get('type')}")
    return res


def _set(name: str, args: dict, cfg=None, auth=None) -> dict:
    """A JMAP /set whose refusals become errors."""
    res = _jmap(name + "/set", args, cfg, auth)
    for k in ("notCreated", "notUpdated", "notDestroyed"):
        for err in (res.get(k) or {}).values():
            if err.get("type") == "primaryKeyViolation":
                raise GraphError("This address already exists on the mail server", 409, "exists")
            if "not authorized to grant" in str(err.get("description")):
                raise GraphError("The mail server doesn't let this console change its administrators", 403, "forbidden")
            raise GraphError(f"Mail server: {err.get('description') or err.get('type')}", 400, err.get("type") or "")
    return res


def _cached(what: str, fn, seconds=60):
    with _lock:
        hit = _cache.get(what)
    if hit and time.time() - hit[0] < seconds:
        return hit[1]
    val = fn()
    with _lock:
        _cache[what] = (time.time(), val)
    return val


def _domains(cfg=None, auth=None) -> list:
    rows = _jmap("x:Domain/get", {"ids": None, "properties": ["name", "enable"]}, cfg, auth)["list"]
    return sorted(({"id": d["id"], "name": d["name"].lower(), "default": False} for d in rows if d.get("enable", True)), key=lambda d: d["name"])


def _directory(cfg=None, auth=None):
    return _jmap("x:Authentication/get", {"ids": ["singleton"]}, cfg, auth)["list"][0].get("directoryId")


def linked() -> bool:
    return bool(_cached("directory", _directory))


# ------------------------------------------------------------------ provider (see linked.py)
def options() -> dict:
    domains, on = _cached("domains", _domains), linked()
    return {"name": get_config()["url"].split("//")[-1], "domains": [{"name": d["name"], "default": i == 0} for i, d in enumerate(domains)], "org_units": [], "create": not on,
            "must_change": False, "linked": on}


def _blocked(perms: dict) -> bool:
    return perms.get("@type") == "Merge" and bool((perms.get("disabledPermissions") or {}).get("authenticate"))


def _view(u: dict, on: bool) -> dict:
    return {"id": u["id"], "service": u.get("name") == SERVICE, "address": u.get("emailAddress") or "", "displayName": u.get("description") or u.get("name") or "", "givenName": "", "surname": "", "jobTitle": "", "department": "",
            "org_unit": "", "enabled": not _blocked(u.get("permissions") or {}), "admin": (u.get("roles") or {}).get("@type") == "Admin", "created": u.get("createdAt") or "",
            "mailbox": True, "used": u.get("usedDiskQuota") or 0, "password": USES_AD if on else True}


def _get_many(ids) -> list:
    on, out = linked(), []
    for i in range(0, len(ids), 200):
        out += [_view(u, on) for u in _jmap("x:Account/get", {"ids": ids[i:i + 200]})["list"] if u.get("@type") == "User"]
    return out


def _uid(v: str) -> str:
    if not ID.match(v or ""):
        raise HTTPException(400, "Bad account ID")
    return v


def get(uid: str) -> dict:
    rows = _get_many([_uid(uid)])
    if not rows:
        raise GraphError("This account isn't on the mail server any more", 404)
    return rows[0]


def _lookup(address: str, cfg=None, auth=None):
    """The ID of the account with this address, or None."""
    local, _, domain = address.partition("@")
    d = next((x for x in _domains(cfg, auth) if x["name"] == domain), None)
    ids = _jmap("x:Account/query", {"filter": {"name": local, "domainId": d["id"]}}, cfg, auth).get("ids") if d else []
    return ids[0] if ids else None


def find(addresses: list) -> list:
    ids = [i for i in (_lookup(a) for a in addresses) if i]
    return _get_many(list(dict.fromkeys(ids))) if ids else []


def search(q: str):
    res = _jmap("x:Account/query", {**({"filter": {"text": q}} if q else {}), "limit": 500})
    ids = res.get("ids") or []
    return sorted((u for u in _get_many(ids) if not u["service"]), key=lambda u: u["displayName"].lower()) if ids else [], len(ids) >= 500


def preflight(a: MailAccount, with_ad: bool) -> list:
    a.address = check_address(a.address, [d["name"] for d in _cached("domains", _domains)], "a domain of the mail server")
    on = linked()
    if on and not with_ad:
        raise GraphError("The mail server takes its accounts from AD. Create the user in AD, with an email address.", 409)
    if not on and _lookup(a.address):
        raise GraphError(f"{a.address} already exists on the mail server", 409)
    if on:
        return ["Email works once they have changed their AD password, for example by signing in to Windows"] if a.must_change else []
    return ["The mail server can't make people change their password at first sign-in, so ask them to"] if a.must_change else []


def in_use(ad: AD, address: str):
    """Linked: two AD users with one address would leave the mail server guessing."""
    if linked() and ad.search(ad.base, f"(mail={adutil.escape_filter(address)})", attrs=["1.1"], limit=1):
        raise GraphError(f"Another object in AD already has the address {address}", 409)


def create_account(a: MailAccount) -> dict:
    if linked():
        return {"ok": True, "id": "", "address": a.address, "password": None, "warnings": [], "linked": True}
    local, _, domain = a.address.partition("@")
    did = next(d["id"] for d in _domains() if d["name"] == domain)
    generated = None if a.password else crypto.generate_password()
    new = {"@type": "User", "name": local, "domainId": did, "description": a.displayName or local, "credentials": {"0": {"@type": "Password", "secret": a.password or generated}}}
    if not a.enabled:
        new["permissions"] = {"@type": "Merge", "enabledPermissions": {}, "disabledPermissions": {k: True for k in BLOCK}}
    uid = _set("x:Account", {"create": {"n": new}})["created"]["n"]["id"]
    return {"ok": True, "id": uid, "address": a.address, "password": generated, "warnings": []}


def edit(u: dict, c: dict):
    if set(c) - {"displayName"}:
        raise GraphError("The mail server only stores a display name", 400)
    if linked():
        raise GraphError("The mail server takes names from AD. Change it there.", 409)
    _set("x:Account", {"update": {u["id"]: {"description": c["displayName"] or None}}})


def set_password(uid: str, password: str, must_change: bool):
    if linked():
        raise GraphError(USES_AD, 409)
    creds = _jmap("x:Account/get", {"ids": [_uid(uid)], "properties": ["credentials"]})["list"][0].get("credentials") or {}
    slot = next((k for k, v in creds.items() if v.get("@type") == "Password"), None)
    change = {f"credentials/{slot}/secret": password} if slot is not None else {"credentials": {**creds, str(len(creds)): {"@type": "Password", "secret": password}}}
    _set("x:Account", {"update": {uid: change}})


def set_blocked(uid: str, blocked: bool):
    cur = _jmap("x:Account/get", {"ids": [_uid(uid)], "properties": ["permissions"]})["list"][0].get("permissions") or {"@type": "Inherit"}
    if cur["@type"] not in ("Inherit", "Merge"):
        raise GraphError("This account has its own set of permissions. Change it in Stalwart's admin.", 409)
    on, off = dict(cur.get("enabledPermissions") or {}), dict(cur.get("disabledPermissions") or {})
    for k in BLOCK:
        if blocked:
            off[k] = True
        else:
            off.pop(k, None)
    _set("x:Account", {"update": {uid: {"permissions": {"@type": "Merge", "enabledPermissions": on, "disabledPermissions": off} if on or off else {"@type": "Inherit"}}}})


# ------------------------------------------------------------------ connection
settings_router = APIRouter(prefix="/api/settings/stalwart", tags=["Mail server"])


def _settings():
    cfg = get_config()
    out = {**{k: cfg[k] for k in ("enabled", "url", "verify_tls")}, "has_key": bool(cfg["key"]), "linked": None, "domains": [], "error": "", "bind_user": BIND_USER}
    if cfg["enabled"]:
        try:
            out["linked"], out["domains"] = linked(), [d["name"] for d in _cached("domains", _domains)]
        except GraphError as e:
            out["error"] = e.message
    return out


@settings_router.get("")
def get_settings(request: Request):
    admin(request)
    return _settings()


def _admin_auth(cfg, user: str, password: str) -> str:
    """The Authorization of a Stalwart administrator, after checking that it is one."""
    auth = _basic(user.strip(), password)
    status, me = _http(cfg, auth, "GET", "/api/account")
    if status == 401:
        raise GraphError("The mail server refused that administrator name or password", 400)
    if status != 200 or not isinstance(me, dict) or "permissions" not in me:
        raise GraphError(f"Unexpected answer from {cfg['url']} (HTTP {status}). It needs Stalwart 1.0 or later, after its first setup.")
    if "sysAuthenticationUpdate" not in me["permissions"]:
        raise GraphError(f"{user} isn't an administrator of the mail server", 400)
    return auth


def _own_key(cfg, auth: str) -> str:
    """Make (or repair) the console's own account on the mail server, and give it a new key."""
    domains = _domains(cfg, auth)
    if not domains:
        raise GraphError("The mail server has no domain yet", 400)
    perms = {"@type": "Merge", "enabledPermissions": {p: True for p in KEY_PERMS}, "disabledPermissions": {}}
    ids = _jmap("x:Account/query", {"filter": {"name": SERVICE}}, cfg, auth).get("ids") or []
    if ids:
        uid = ids[0]
        _set("x:Account", {"update": {uid: {"permissions": perms, "roles": {"@type": "User"}}}}, cfg, auth)
    else:
        uid = _set("x:Account", {"create": {"n": {"@type": "User", "name": SERVICE, "domainId": domains[0]["id"], "description": KEY_NAME, "permissions": perms}}}, cfg, auth)["created"]["n"]["id"]
    old = [k["id"] for k in _jmap("x:ApiKey/get", {"accountId": uid, "ids": None, "properties": ["description"]}, cfg, auth)["list"]]
    if old:
        _set("x:ApiKey", {"accountId": uid, "destroy": old}, cfg, auth)
    return _set("x:ApiKey", {"accountId": uid, "create": {"k": {"description": KEY_NAME, "permissions": {"@type": "Inherit"}}}}, cfg, auth)["created"]["k"]["secret"]


class ConnectIn(BaseModel):
    url: str
    verify_tls: bool = True
    admin: str = ""           # an administrator, used once to make the console's own account. Empty: keep what's there
    password: str = ""


@settings_router.post("/connect")
def connect(b: ConnectIn, request: Request):
    s = admin(request)
    url = b.url.strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    if not re.match(r"^https://[A-Za-z0-9.-]+(:\d{1,5})?$", url):
        raise HTTPException(400, "The address looks like https://mail.example.com. Plain http isn't used, because passwords pass through it.")
    old = get_config()
    cfg = {**DEFAULTS, "url": url, "verify_tls": b.verify_tls, "key": old["key"] if old["url"] == url else ""}
    try:
        if b.admin:
            cfg["key"] = crypto.encrypt(_own_key(cfg, _admin_auth(cfg, b.admin, b.password)))
        if not cfg["key"]:
            raise GraphError("Enter an administrator of the mail server", 400)
        status, me = _http(cfg, _key_auth(cfg), "GET", "/api/account")
        if status != 200 or not isinstance(me, dict):
            raise GraphError("The mail server doesn't accept that key", 400)
        if any(p not in (me.get("permissions") or []) for p in KEY_PERMS):
            raise GraphError("The console's account there lost some of its permissions. Enter an administrator to set it up again.", 400)
        domains = _domains(cfg)
    except GraphError as e:
        audit(s, "stalwart.connect", url, False, {"error": e.message})
        raise
    cfg["enabled"] = True
    _save(cfg)
    audit(s, "stalwart.connect", url, True, {"domains": [d["name"] for d in domains], "new_key": bool(b.admin)})
    return _settings()


@settings_router.post("/disconnect")
def disconnect(request: Request):
    s = admin(request)
    url = get_config()["url"]
    _save(dict(DEFAULTS))
    audit(s, "stalwart.disconnect", url, True)
    return _settings()


# ------------------------------------------------------------------ linking it to AD
class LinkIn(BaseModel):
    admin: str
    password: str
    dc_id: int
    person_dn: str             # becomes an administrator of the mail server: the old admin's password stops working
    person_password: str
    bind_user: str = ""        # empty: make (or renew) an ordinary account for it
    bind_password: str = ""


def _dc_trust(dc) -> tuple:
    """How the mail server can check this DC's certificate: (settings, whether it's checked)."""
    from .ldapscert import _context, _handshake, _roots_pem
    from .pkistore import _ldaps_port
    port = _ldaps_port(dc)
    for pem in ("", _roots_pem(), dc.get("ca_cert") or ""):
        try:
            _handshake(dc["host"], port, _context(pem, system=not pem), dc["host"])
        except Exception:  # noqa: BLE001 - try the next one
            continue
        return ({"allowInvalidCerts": False, "tlsSettings": {"@type": "Default"} if not pem else {
            "@type": "Custom", "caCertificates": {"@type": "Text", "value": pem}, "certificate": {"@type": "None"}, "privateKey": {"@type": "None"}, "revocationLists": {"@type": "None"}}}, True)
    return {"allowInvalidCerts": True, "tlsSettings": {"@type": "Default"}}, False


def _bind_account(ad: AD, dc, b: LinkIn) -> tuple:
    if b.bind_user.strip():
        user, pw = b.bind_user.strip(), b.bind_password
        user = user if "@" in user or "=" in user else f"{user}@{ad.info['domain']}"
        try:
            ldap_connect(dc, user, pw).unbind()
        except LdapError as e:
            raise GraphError(f"The account the mail server should use can't sign in to AD: {e.message}", 400)
        return user, pw
    pw, upn = crypto.generate_password(32), f"{BIND_USER}@{ad.info['domain']}"
    note = "Lets the mail server look up people in AD (made by Directory Admin Center). Needs no rights."
    old = ad.search(ad.base, f"(sAMAccountName={BIND_USER})", attrs=["description"], limit=1)
    if old and note not in str(adutil.first(old[0], "description", "")):
        raise GraphError(f"There is already another account called {BIND_USER} in AD. Enter the account to use yourself.", 409)
    if old:
        ad.set_password(old[0]["dn"], pw)
    else:
        create_user(ad, NewUser(parent=f"CN=Users,{ad.base}", cn=BIND_USER, displayName=BIND_USER, sAMAccountName=BIND_USER, userPrincipalName=upn, password=pw, must_change=False,
                                password_never_expires=True, cannot_change_password=True, attributes={"description": note}))
    return upn, pw


def _switch(cfg, auth, directory):
    """Make Stalwart use this directory (None: its own accounts), from this moment on."""
    _set("x:Authentication", {"update": {"singleton": {"directoryId": directory}}}, cfg, auth)
    _set("x:Action", {"create": {"r": {"@type": "ReloadSettings"}}}, cfg, auth)
    _set("x:Action", {"create": {"c": {"@type": "InvalidateCaches"}}}, cfg, auth)
    _forget()


@settings_router.post("/link")
def link(b: LinkIn, request: Request, ad: AD = Depends(ad_dep)):
    """Let the mail server check people against AD. Proven with a real sign-in, and undone if that fails."""
    s = admin(request)
    cfg = get_config()
    if not cfg["enabled"]:
        raise HTTPException(409, "Connect the mail server first")
    dc = dcstore.get_dc(b.dc_id)
    if not dc or (dc.get("domain") or "").lower() != ad.info["domain"].lower():
        raise HTTPException(400, "Choose a domain controller of the domain you're working in")
    from .pkistore import _ldaps_port
    steps, warnings, temp, made = [], [], None, None
    try:
        root = _admin_auth(cfg, b.admin, b.password)
        person = ad.get(b.person_dn, ["mail", "userPrincipalName", "sAMAccountName", "displayName"])
        mail = str(adutil.first(person, "mail", "") if person else "").lower()
        names = {d["name"]: d["id"] for d in _domains(cfg, root)}
        if mail.partition("@")[2] not in names:
            raise GraphError(f"The person who becomes administrator of the mail server needs an email address in AD that ends in {' or '.join('@' + n for n in names)}", 400)
        try:
            ldap_connect(dc, adutil.first(person, "userPrincipalName") or f"{adutil.first(person, 'sAMAccountName')}@{ad.info['domain']}", b.person_password).unbind()
        except LdapError as e:
            raise GraphError(f"The AD password of {mail} isn't right: {e.message}", 400)
        bind, bind_pw = _bind_account(ad, dc, b)
        steps.append(f"The mail server looks people up as {bind}")
        # passwords of Stalwart's own accounts stop working in a moment, keys don't: this one finishes the job, or undoes it
        temp = _set("x:ApiKey", {"create": {"k": {"description": KEY_NAME + " (temporary)", "permissions": {"@type": "Inherit"}}}}, cfg, root)["created"]["k"]
        t = "Bearer " + temp["secret"]
        uid = _lookup(mail, cfg, t) or _set("x:Account", {"create": {"n": {"@type": "User", "name": mail.split("@")[0], "domainId": names[mail.split("@")[1]],
                                                                          "description": adutil.first(person, "displayName") or mail}}}, cfg, t)["created"]["n"]["id"]
        _set("x:Account", {"update": {uid: {"roles": {"@type": "Admin"}}}}, cfg, t)
        steps.append(f"{mail} is now an administrator of the mail server")
        trust, checked = _dc_trust(dc)
        if not checked:
            warnings.append(f"The mail server doesn't check {dc['name']}'s certificate, because it isn't from a CA known here. Set up LDAPS under Certificates, then link again.")
        d = {"@type": "Ldap", "description": DIR_NAME, "url": f"ldaps://{dc['host']}:{_ldaps_port(dc)}", **trust, "baseDn": ad.base, "bindDn": bind, "bindSecret": {"@type": "Value", "secret": bind_pw},
             "bindAuthentication": True, "filterLogin": "(&(objectCategory=person)(objectClass=user)(mail=?))", "filterRecipient": "(&(objectCategory=person)(objectClass=user)(mail=?))",
             "attrEmail": {"mail": True}, "attrEmailAlias": {}, "attrDescription": {"displayName": True}, "attrMemberOf": {}, "attrClass": {"objectClass": True}, "attrSecret": {}, "attrSecretChanged": {"pwdLastSet": True}}
        before = _directory(cfg, t)
        made = _set("x:Directory", {"create": {"d": d}}, cfg, t)["created"]["d"]["id"]
        _switch(cfg, t, made)
        good = False
        for _ in range(4):
            time.sleep(1.5)
            status, me = _http(cfg, _basic(mail, b.person_password), "GET", "/api/account")
            good = status == 200 and "sysAuthenticationUpdate" in ((me or {}).get("permissions") or [])
            if good:
                break
        if not good:
            _switch(cfg, t, before)
            _set("x:Directory", {"destroy": [made]}, cfg, t)
            raise GraphError(f"{mail} couldn't sign in to the mail server with their AD password, so everything was put back. The mail server probably can't reach {dc['host']}:{_ldaps_port(dc)}, "
                             "or can't look up that name.", 502)
        steps.append(f"Checked: {mail} signs in to the mail server with their AD password")
        old = [x["id"] for x in _jmap("x:Directory/get", {"ids": None, "properties": ["description"]}, cfg, t)["list"] if x.get("description") == DIR_NAME and x["id"] != made]
        if old:
            _set("x:Directory", {"destroy": old}, cfg, t)
    except (GraphError, LdapError) as e:
        audit(s, "stalwart.link", cfg["url"], False, {"error": e.message})
        raise
    finally:
        if temp:
            try:
                _set("x:ApiKey", {"destroy": [temp["id"]]}, cfg, "Bearer " + temp["secret"])
            except GraphError:
                warnings.append(f"Delete the API key “{KEY_NAME} (temporary)” in Stalwart's admin: that didn't work from here")
        _forget()
    audit(s, "stalwart.link", cfg["url"], True, {"dc": dc["name"], "administrator": mail, "bind": bind, "warnings": warnings})
    return {"ok": True, "steps": steps, "warnings": warnings, "administrator": mail}


class UnlinkIn(BaseModel):
    admin: str
    password: str


@settings_router.post("/unlink")
def unlink(b: UnlinkIn, request: Request):
    s = admin(request)
    cfg = get_config()
    auth = _admin_auth(cfg, b.admin, b.password)
    temp = _set("x:ApiKey", {"create": {"k": {"description": KEY_NAME + " (temporary)", "permissions": {"@type": "Inherit"}}}}, cfg, auth)["created"]["k"]
    try:
        _switch(cfg, "Bearer " + temp["secret"], None)
    finally:
        _set("x:ApiKey", {"destroy": [temp["id"]]}, cfg, "Bearer " + temp["secret"])
    audit(s, "stalwart.unlink", cfg["url"], True)
    return _settings()


router = account_routes("stalwart", sys.modules[__name__])
