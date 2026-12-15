"""Microsoft Graph client for the Microsoft 365 section.

Signs in as an app registration (client credentials) with a certificate made here, or a client secret. Only talks to
Microsoft's fixed addresses, never follows redirects, and keeps access tokens in memory only.
"""
import base64
import datetime as dt
import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import jwt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException

from . import crypto, db

CLOUDS = {
    "global": {"label": "Microsoft 365 (worldwide)", "login": "https://login.microsoftonline.com", "graph": "https://graph.microsoft.com"},
    "usgov": {"label": "US Government (GCC High)", "login": "https://login.microsoftonline.us", "graph": "https://graph.microsoft.us"},
    "dod": {"label": "US Government (DoD)", "login": "https://login.microsoftonline.us", "graph": "https://dod-graph.microsoft.us"},
    "china": {"label": "China (21Vianet)", "login": "https://login.chinacloudapi.cn", "graph": "https://microsoftgraph.chinacloudapi.cn"},
}
DEFAULTS = {"enabled": False, "cloud": "global", "tenant": "", "client_id": "", "auth": "cert", "secret": "", "cert": None, "next_cert": None,
            "usage_location": ""}
CERT_YEARS = 2

_tokens: dict = {}   # credential key -> (expires, token, roles)
_cache: dict = {}    # (credential key, what) -> (time, value)
_lock = threading.Lock()


class GraphError(HTTPException):
    """An error from Microsoft, worded for the person using the console. Never a 401: that would sign them out of the console."""
    def __init__(self, message: str, status: int = 502, code: str = ""):
        super().__init__(409 if status == 401 else status, message)
        self.message, self.code = message, code


# ------------------------------------------------------------------ settings
def get_config() -> dict:
    return {**DEFAULTS, **(db.get_setting("m365") or {})}


def enabled() -> bool:
    return bool(get_config()["enabled"])


def config_or_error() -> dict:
    cfg = get_config()
    if not cfg["enabled"]:
        raise GraphError("Microsoft 365 isn't connected. Set it up in Settings > Microsoft 365.", 409)
    return cfg


def forget():
    with _lock:
        _tokens.clear()
        _cache.clear()


def new_certificate() -> dict:
    """A key pair for signing in to Microsoft. The private key stays here; only the certificate is uploaded to Entra."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Directory Admin Center")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1)).not_valid_after(now + dt.timedelta(days=365 * CERT_YEARS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(key, hashes.SHA256()))
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    return {"cert": cert.public_bytes(serialization.Encoding.PEM).decode(), "key": crypto.encrypt(pem),
            "sha1": cert.fingerprint(hashes.SHA1()).hex().upper(), "not_after": cert.not_valid_after_utc.isoformat()}  # SHA-1: what Entra shows


# ------------------------------------------------------------------ http
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_NoRedirect())


def _send(method, url, data=None, headers=None):
    """(status, headers, parsed body); raises only when Microsoft can't be reached."""
    req = urllib.request.Request(url, data=data, method=method, headers={"Accept": "application/json", **(headers or {})})
    try:
        with _opener.open(req, timeout=30) as r:
            status, hdrs, raw = r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        status, hdrs, raw = e.code, e.headers, e.read()
    except (urllib.error.URLError, OSError) as e:
        raise GraphError(f"Can't reach {urllib.parse.urlsplit(url).hostname}: {getattr(e, 'reason', e)}. The console needs internet access (HTTPS) for this.", 502)
    try:
        return status, hdrs, json.loads(raw) if raw else None
    except ValueError:
        return status, hdrs, None


# ------------------------------------------------------------------ sign-in
_HINTS = {
    "AADSTS7000215": "The client secret is wrong. Copy the secret's Value, not its ID.",
    "AADSTS7000222": "The client secret has expired. Create a new one in Entra.",
    "AADSTS700016": "Microsoft doesn't know this client ID in this tenant. Check both IDs on the app's Overview page.",
    "AADSTS90002": "Microsoft doesn't know this tenant. Check the tenant ID on the app's Overview page.",
    "AADSTS900023": "That isn't a valid tenant ID.",
    "AADSTS700027": "Microsoft doesn't know this certificate. Upload the console's current certificate to the app (Certificates & secrets > Certificates).",
}


def _cred_key(cfg, cert) -> str:
    return hashlib.sha256("|".join([cfg["cloud"], cfg["tenant"], cfg["client_id"], cert["sha1"] if cert else cfg.get("secret", "")]).encode()).hexdigest()


def _active_cert(cfg):
    return cfg.get("cert") if cfg["auth"] == "cert" else None


def _assertion(cfg, cert, token_url: str) -> str:
    pem = crypto.decrypt(cert["key"])
    if not pem:
        raise GraphError("The stored private key can't be decrypted (did APP_SECRET_KEY change?). Make a new certificate.", 409)
    der = x509.load_pem_x509_certificate(cert["cert"].encode()).public_bytes(serialization.Encoding.DER)
    thumb = base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=").decode()
    now = int(time.time())
    return jwt.encode({"aud": token_url, "iss": cfg["client_id"], "sub": cfg["client_id"], "jti": str(uuid.uuid4()), "nbf": now - 30, "iat": now, "exp": now + 300},
                      pem, algorithm="PS256", headers={"x5t#S256": thumb})


def _roles(token: str):
    """The permissions the token carries, or None if it can't be read (Microsoft doesn't promise its format)."""
    try:
        part = token.split(".")[1]
        return sorted(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("roles") or [])
    except Exception:  # noqa: BLE001
        return None


def sign_in(cfg, cert=None, fresh=False):
    """(access token, granted permissions)."""
    cert = cert or _active_cert(cfg)
    if not cfg["tenant"] or not cfg["client_id"]:
        raise GraphError("Enter the tenant ID and client ID first", 400)
    if cfg["auth"] == "cert" and not cert:
        raise GraphError("Create the certificate first, and upload it to the app in Entra", 400)
    key = _cred_key(cfg, cert)
    with _lock:
        hit = _tokens.get(key)
    if hit and not fresh and hit[0] > time.time() + 120:
        return hit[1], hit[2]
    cloud = CLOUDS[cfg["cloud"]]
    url = f"{cloud['login']}/{urllib.parse.quote(cfg['tenant'], safe='')}/oauth2/v2.0/token"
    form = {"client_id": cfg["client_id"], "scope": cloud["graph"] + "/.default", "grant_type": "client_credentials"}
    if cfg["auth"] == "cert":
        form.update(client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer", client_assertion=_assertion(cfg, cert, url))
    else:
        secret = crypto.decrypt(cfg.get("secret") or "")
        if not secret:
            raise GraphError("Enter the client secret first", 400)
        form["client_secret"] = secret
    status, _, body = _send("POST", url, urllib.parse.urlencode(form).encode(), {"Content-Type": "application/x-www-form-urlencoded"})
    token = (body or {}).get("access_token") if status == 200 else None
    if not token:
        desc = str((body or {}).get("error_description") or (body or {}).get("error") or f"HTTP {status}")
        code = (re.search(r"AADSTS\d+", desc) or [""])[0]
        raise GraphError("Microsoft refused the sign-in: " + _HINTS.get(code, re.split(r"\s*(?:Trace ID|\r?\n)", desc)[0][:300]) + (f" ({code})" if code in _HINTS else ""), 409, code)
    roles = _roles(token)
    with _lock:
        _tokens[key] = (time.time() + int(body.get("expires_in") or 3600), token, roles)
    return token, roles


# ------------------------------------------------------------------ Graph
def call(cfg, method: str, path: str, body=None, params: dict | None = None, hint: str = "", cert=None):
    """One Graph v1.0 request. hint: what a 403 most likely means for this request."""
    base = CLOUDS[cfg["cloud"]]["graph"] + "/v1.0/"
    if path.startswith("https://"):
        if not path.startswith(base):  # a next-page link: the token only ever goes to Graph
            raise GraphError("Microsoft sent an unexpected address")
        url = path
    else:
        url = base + path.lstrip("/") + ("?" + urllib.parse.urlencode(params, quote_via=urllib.parse.quote) if params else "")
    status = 0
    for attempt in range(4):
        token, _ = sign_in(cfg, cert, fresh=attempt > 0 and status == 401)
        headers = {"Authorization": "Bearer " + token, **({"Content-Type": "application/json"} if body is not None else {})}
        status, hdrs, out = _send(method, url, json.dumps(body).encode() if body is not None else None, headers)
        if status < 300:
            return out
        if status == 401 and attempt == 0:
            continue
        # 429 means nothing was done yet; other server errors are only repeated for reads
        if (status == 429 or (status in (502, 503, 504) and method == "GET")) and attempt < 3:
            try:
                wait = float(hdrs.get("Retry-After") or 2)
            except ValueError:
                wait = 2
            if wait <= 15:
                time.sleep(wait)
                continue
        break
    err = (out or {}).get("error") if isinstance(out, dict) else None
    err = err if isinstance(err, dict) else {}
    msg = str(err.get("message") or f"HTTP {status}")[:500]
    if status == 403:
        msg = f"Microsoft doesn't allow this: {msg}" + (f" {hint}" if hint else " Check the app's permissions in Settings > Microsoft 365.")
    elif status == 429:
        msg = "Microsoft is limiting requests right now. Try again in a minute."
    elif status == 404:
        msg = f"Not found in Microsoft 365: {msg}"
    else:
        msg = f"Microsoft: {msg}"
    raise GraphError(msg, status if 400 <= status < 500 else 502, str(err.get("code") or ""))


def call_all(cfg, path, params=None, limit=1000, hint="", cert=None):
    """A list, following its pages. Returns (items, whether there were more)."""
    out, page = [], call(cfg, "GET", path, params=params, hint=hint, cert=cert)
    while True:
        out += (page or {}).get("value") or []
        nxt = (page or {}).get("@odata.nextLink")
        if not nxt or len(out) >= limit:
            return out[:limit], bool(nxt) or len(out) > limit
        page = call(cfg, "GET", nxt, hint=hint, cert=cert)


def cached(cfg, what: str, fn, seconds=60):
    key = (_cred_key(cfg, _active_cert(cfg)), what)
    with _lock:
        hit = _cache.get(key)
    if hit and time.time() - hit[0] < seconds:
        return hit[1]
    val = fn()
    with _lock:
        _cache[key] = (time.time(), val)
    return val


def drop_cache(what: str):
    with _lock:
        for k in [k for k in _cache if k[1] == what]:
            _cache.pop(k)
