"""OpenID Connect sign-in (authentik, Keycloak, Entra ID, Okta, ...).

Authorization Code flow with PKCE. The ID token is validated (signature against the provider's
JWKS, issuer, audience, expiry, nonce). The console role comes from the user's groups claim.

OIDC gives us the person's identity but not their AD password, so - like local console users -
OIDC users manage AD through the configured service account; the console's audit log records the
real person ("oidc:<name>", via the service account).
"""
import base64
import hashlib
import json
import secrets
import ssl
import threading
import time
import urllib.parse
import urllib.request

import jwt
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from .. import config, crypto, db, sessions

router = APIRouter(tags=["oidc"])

FLOW_COOKIE = "dac_oidc"
_flows = {}           # flow id -> {state, nonce, verifier, created}
_flow_lock = threading.Lock()
_cache = {}           # issuer -> (time, discovery, jwks_client)

DEFAULTS = {"enabled": False, "display_name": "Sign in with SSO", "issuer": "", "client_id": "", "client_secret": "",
            "scopes": "openid profile email groups", "username_claim": "preferred_username", "groups_claim": "groups",
            "admin_groups": [], "operator_groups": [], "readonly_groups": [], "role_mappings": [], "default_role": "",
            "public_url": "", "verify_tls": True, "ca_cert": "", "hide_password_login": False}


def get_config(with_secret=False) -> dict:
    c = dict(DEFAULTS)
    c.update(db.get_setting("oidc", {}) or {})
    if with_secret:
        c["client_secret"] = crypto.decrypt(c.get("client_secret", ""))
    else:
        c["has_client_secret"] = bool(c.get("client_secret"))
        c["client_secret"] = ""
    return c


def _ssl_ctx(cfg):
    if not cfg.get("verify_tls", True):
        return ssl._create_unverified_context()
    ctx = ssl.create_default_context()
    if cfg.get("ca_cert"):
        ctx.load_verify_locations(cadata=cfg["ca_cert"])
    return ctx


def _http_json(url, cfg, data=None, headers=None):
    # Only web addresses (urllib would also open file:// and ftp://), and the secret and tokens only over TLS
    u = urllib.parse.urlsplit(url or "")
    if u.scheme not in ("https", "http") or not u.hostname:
        raise HTTPException(400, f"{url} isn't a web address")
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        raise HTTPException(400, f"{url} uses plain http. Use https, so the client secret and tokens are encrypted.")
    req = urllib.request.Request(url, data=data, headers={"Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_ctx(cfg)) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:300]
        raise HTTPException(502, f"{url} returned HTTP {e.code}: {body}")
    except ssl.SSLError as e:
        raise HTTPException(502, f"TLS error talking to {url}: {e}. Add the provider's CA certificate (or its issuing CA) "
                                 "in the OpenID settings.")
    except (urllib.error.URLError, OSError) as e:
        raise HTTPException(502, f"Cannot reach {url}: {getattr(e, 'reason', e)}")


def discovery(cfg, refresh=False) -> dict:
    issuer = cfg["issuer"].rstrip("/")
    if not issuer:
        raise HTTPException(400, "Set the issuer URL first")
    c = _cache.get(issuer)
    if c and not refresh and time.time() - c[0] < 3600:
        return c[1]
    doc = _http_json(issuer + "/.well-known/openid-configuration", cfg)
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"):
        if not doc.get(k):
            raise HTTPException(502, f"The provider's discovery document has no {k}")
    _cache[issuer] = (time.time(), doc)
    return doc


def _jwks(cfg, doc, refresh=False):
    key = "jwks:" + doc["jwks_uri"]
    c = _cache.get(key)
    if c and not refresh and time.time() - c[0] < 3600:
        return c[1]
    keys = _http_json(doc["jwks_uri"], cfg)
    _cache[key] = (time.time(), keys)
    return keys


def _redirect_uri(cfg, request: Request) -> str:
    base = (cfg.get("public_url") or str(request.base_url)).rstrip("/")
    return base + "/api/auth/oidc/callback"


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _purge_flows():
    now = time.time()
    with _flow_lock:
        for k in [k for k, v in _flows.items() if now - v["created"] > 600]:
            _flows.pop(k, None)


# ------------------------------------------------------------------ flow
@router.get("/api/auth/oidc/login")
def oidc_login(request: Request):
    cfg = get_config(with_secret=True)
    if not cfg["enabled"]:
        raise HTTPException(404, "OpenID sign-in is not enabled")
    doc = discovery(cfg)
    _purge_flows()
    flow_id, state, nonce = (secrets.token_urlsafe(24) for _ in range(3))
    verifier = secrets.token_urlsafe(64)  # RFC 7636: 43-128 characters (this is 86)
    with _flow_lock:
        _flows[flow_id] = {"state": state, "nonce": nonce, "verifier": verifier, "created": time.time()}
    params = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": _redirect_uri(cfg, request),
              "scope": cfg["scopes"] or "openid", "state": state, "nonce": nonce,
              "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256"}
    resp = RedirectResponse(doc["authorization_endpoint"] + ("&" if "?" in doc["authorization_endpoint"] else "?")
                            + urllib.parse.urlencode(params), status_code=302)
    # Lax so the browser sends it back on the provider's top-level redirect to our callback
    resp.set_cookie(FLOW_COOKIE, flow_id, httponly=True, secure=True, samesite="lax", max_age=600, path="/api/auth/oidc")
    return resp


def _fail(msg: str):
    return RedirectResponse("/?oidc_error=" + urllib.parse.quote(msg[:300]), status_code=302)


def _claims_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    return [str(x) for x in v]


def _role_for(cfg, groups: list) -> str:
    """Admin first, then custom role mappings in the order configured, then Operator, Read-only, default."""
    from .. import permissions
    lower = {g.lower() for g in groups}
    hit = lambda names: any(g.strip().lower() in lower for g in names or [] if g.strip())  # noqa: E731
    known = permissions.roles()
    if hit(cfg.get("admin_groups")):
        return "admin"
    for m in cfg.get("role_mappings") or []:
        if m.get("role") in known and hit(m.get("groups")):
            return m["role"]
    for role in ("operator", "readonly"):
        if hit(cfg.get(f"{role}_groups")):
            return role
    d = cfg.get("default_role") or ""
    return d if d in known else ""


@router.get("/api/auth/oidc/callback")
def oidc_callback(request: Request, code: str = "", state: str = "", error: str = "", error_description: str = ""):
    cfg = get_config(with_secret=True)
    ip = request.client.host if request.client else "?"
    if error:
        return _fail(f"The identity provider refused the sign-in: {error_description or error}")
    flow_id = request.cookies.get(FLOW_COOKIE, "")
    with _flow_lock:
        flow = _flows.pop(flow_id, None)
    if not cfg["enabled"] or not flow or not secrets.compare_digest(flow["state"], state or ""):
        return _fail("The sign-in request expired or was not started here. Please try again.")
    try:
        doc = discovery(cfg)
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": _redirect_uri(cfg, request),
                "code_verifier": flow["verifier"], "client_id": cfg["client_id"]}
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cfg["client_secret"]:
            basic = base64.b64encode(f"{urllib.parse.quote(cfg['client_id'])}:{urllib.parse.quote(cfg['client_secret'])}".encode()).decode()
            headers["Authorization"] = f"Basic {basic}"
        tok = _http_json(doc["token_endpoint"], cfg, urllib.parse.urlencode(form).encode(), headers)
        id_token = tok.get("id_token")
        if not id_token:
            return _fail("The identity provider returned no ID token (is the 'openid' scope enabled?)")
        claims = _validate_id_token(cfg, doc, id_token, flow["nonce"])
        groups_claim = cfg.get("groups_claim") or "groups"
        if groups_claim not in claims and doc.get("userinfo_endpoint") and tok.get("access_token"):
            claims.update(_http_json(doc["userinfo_endpoint"], cfg, headers={"Authorization": f"Bearer {tok['access_token']}"}))
    except HTTPException as e:
        db.audit("?", "oidc", "", "auth.login", "", False, {"ip": ip, "error": e.detail})
        return _fail(str(e.detail))
    except jwt.PyJWTError as e:
        db.audit("?", "oidc", "", "auth.login", "", False, {"ip": ip, "error": f"ID token rejected: {e}"})
        return _fail(f"The ID token could not be verified: {e}")
    username = str(claims.get(cfg.get("username_claim") or "preferred_username") or claims.get("email") or claims["sub"])
    groups = _claims_list(claims.get(groups_claim))
    role = _role_for(cfg, groups)
    if not role:
        db.audit(f"oidc:{username}", "oidc", "", "auth.login", username, False, {"ip": ip, "groups": groups, "error": "no role"})
        return _fail(f"{username} signed in, but isn't in any group that's allowed to use this console "
                     f"(groups received: {', '.join(groups) or 'none'}).")
    dc = sessions.service_account_dc()
    s = sessions.create(kind="oidc", username=username, display_name=str(claims.get("name") or username),
                        role=role, dc_id=dc["id"] if dc else 0, upn=str(claims.get("email") or ""))
    db.audit(s.actor, "oidc", dc["name"] if dc else "", "auth.login", username, True,
             {"ip": ip, "role": role, "groups": groups, "issuer": claims.get("iss")})
    # The provider redirected here cross-site, so a SameSite=Strict cookie wouldn't be sent on a further
    # redirect. Land on a tiny page that navigates to the app from our own origin instead.
    resp = HTMLResponse("<!doctype html><meta charset=utf-8><title>Signing in…</title>"
                        "<script>location.replace('/')</script><noscript><a href='/'>Continue</a></noscript>",
                        headers={"Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; frame-ancestors 'none'"})
    resp.set_cookie(sessions.COOKIE, s.id, httponly=True, secure=True, samesite="strict",
                    max_age=config.SESSION_MAX_HOURS * 3600, path="/")
    resp.delete_cookie(FLOW_COOKIE, path="/api/auth/oidc")
    return resp


ASYMMETRIC_ALGS = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}


def _validate_id_token(cfg, doc, token: str, nonce: str) -> dict:
    header = jwt.get_unverified_header(token)
    alg = header.get("alg", "RS256")
    if alg not in ASYMMETRIC_ALGS and not (alg in ("HS256", "HS384", "HS512") and cfg["client_secret"]):
        raise jwt.InvalidTokenError(f"signing algorithm {alg} isn't accepted")
    if alg.startswith("HS"):
        key = cfg["client_secret"]
    else:
        keys = _jwks(cfg, doc)
        match = [k for k in keys.get("keys", []) if not header.get("kid") or k.get("kid") == header.get("kid")]
        if not match:  # provider rotated its keys
            keys = _jwks(cfg, doc, refresh=True)
            match = [k for k in keys.get("keys", []) if not header.get("kid") or k.get("kid") == header.get("kid")]
        if not match:
            raise jwt.InvalidTokenError("no matching signing key in the provider's JWKS")
        key = jwt.PyJWK(match[0]).key
    claims = jwt.decode(token, key, algorithms=[alg], audience=cfg["client_id"], issuer=doc["issuer"],
                        options={"require": ["exp", "iat", "sub"]}, leeway=60)
    if claims.get("nonce") != nonce:
        raise jwt.InvalidTokenError("nonce mismatch")
    return claims


# ------------------------------------------------------------------ settings
def _admin(request: Request):
    s = sessions.get(request)
    sessions.require_admin(s)
    return s


@router.get("/api/settings/oidc")
def get_settings(request: Request):
    _admin(request)
    c = get_config()
    c["redirect_uri"] = _redirect_uri(c, request)
    c["service_account"] = bool(sessions.service_account())
    return c


class OidcIn(BaseModel):
    enabled: bool = False
    display_name: str = "Sign in with SSO"
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""          # empty = keep the stored one; "__clear__" removes it
    scopes: str = "openid profile email groups"
    username_claim: str = "preferred_username"
    groups_claim: str = "groups"
    admin_groups: list[str] = []
    operator_groups: list[str] = []
    readonly_groups: list[str] = []
    role_mappings: list[dict] = []   # [{"role": "<custom role id>", "groups": [...]}]
    default_role: str = ""
    public_url: str = ""
    verify_tls: bool = True
    ca_cert: str = ""
    hide_password_login: bool = False


@router.put("/api/settings/oidc")
def save_settings(body: OidcIn, request: Request):
    s = _admin(request)
    from .. import permissions
    known = permissions.roles()
    if body.default_role and body.default_role not in known:
        raise HTTPException(400, "Unknown default role")
    for m in body.role_mappings:
        if m.get("role") not in known:
            raise HTTPException(400, f"Unknown role in group mappings: {m.get('role')}")
    if body.enabled and (not body.issuer or not body.client_id):
        raise HTTPException(400, "Issuer URL and client ID are required to enable OpenID sign-in")
    old = db.get_setting("oidc", {}) or {}
    data = body.dict()
    data["issuer"] = data["issuer"].rstrip("/")
    for k in ("admin_groups", "operator_groups", "readonly_groups"):
        data[k] = [g.strip() for g in data[k] if g.strip()]
    data["role_mappings"] = [{"role": m["role"], "groups": [g.strip() for g in m.get("groups", []) if g.strip()]}
                             for m in body.role_mappings if m.get("role")]
    if body.client_secret == "__clear__":
        data["client_secret"] = ""
    elif body.client_secret:
        data["client_secret"] = crypto.encrypt(body.client_secret)
    else:
        data["client_secret"] = old.get("client_secret", "")
    if body.hide_password_login and not body.enabled:
        data["hide_password_login"] = False
    db.set_setting("oidc", data)
    _cache.clear()
    sessions.audit(s, "settings.oidc", data["issuer"], True,
                   {k: v for k, v in data.items() if k not in ("client_secret", "ca_cert")})
    return {"ok": True}


@router.post("/api/settings/oidc/test")
def test_settings(body: OidcIn, request: Request):
    """Fetch the provider's discovery document and signing keys with the values in the form."""
    _admin(request)
    cfg = get_config(with_secret=True)
    cfg.update({k: v for k, v in body.dict().items() if k != "client_secret"})
    cfg["issuer"] = cfg["issuer"].rstrip("/")
    doc = discovery(cfg, refresh=True)
    keys = _jwks(cfg, doc, refresh=True)
    warnings = []
    if doc["issuer"].rstrip("/") != cfg["issuer"]:
        warnings.append(f"The provider calls itself '{doc['issuer']}', not '{cfg['issuer']}'. Use exactly that value.")
    if "S256" not in (doc.get("code_challenge_methods_supported") or ["S256"]):
        warnings.append("The provider doesn't advertise PKCE (S256).")
    scopes = set((doc.get("scopes_supported") or []))
    if scopes and "groups" in (cfg.get("scopes") or "") and "groups" not in scopes:
        warnings.append("The provider doesn't list a 'groups' scope; group claims may come from another scope or a property mapping.")
    return {"ok": True, "issuer": doc["issuer"], "authorization_endpoint": doc["authorization_endpoint"],
            "token_endpoint": doc["token_endpoint"], "userinfo_endpoint": doc.get("userinfo_endpoint"),
            "end_session_endpoint": doc.get("end_session_endpoint"), "signing_keys": len(keys.get("keys", [])),
            "redirect_uri": _redirect_uri(cfg, request), "warnings": warnings}


def public_info() -> dict:
    c = get_config()
    return {"enabled": bool(c["enabled"]), "display_name": c["display_name"],
            "hide_password_login": bool(c["enabled"] and c.get("hide_password_login"))}
