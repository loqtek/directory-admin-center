"""Web-server TLS: certificate storage, hot reload and automatic renewal.

Files in CERT_DIR (default /data/certs):
  server.crt        leaf + intermediates (what the server presents)
  server.key        leaf private key (0600)
  ca.crt            root CA (optional, for download / chain checks)
  issuer.crt        issuing CA chain (mode "issued")
  issuer.key.enc    issuing CA key, Fernet-encrypted with APP_SECRET_KEY (mode "issued")

Hot reload: run.py hands us uvicorn's SSLContext. We install an SNI callback that
switches every new handshake to the most recently loaded context, so a new
certificate (even with a different key type) takes effect without a restart.
"""
import logging
import os
import shutil
import ssl
import threading
import time

from . import crypto, db, pki

log = logging.getLogger("app.tls")

CERT_DIR = os.environ.get("CERT_DIR", "/data/certs")
SERVER_CRT = os.path.join(CERT_DIR, "server.crt")
SERVER_KEY = os.path.join(CERT_DIR, "server.key")
CA_CRT = os.path.join(CERT_DIR, "ca.crt")
ISSUER_CRT = os.path.join(CERT_DIR, "issuer.crt")
ISSUER_KEY = os.path.join(CERT_DIR, "issuer.key.enc")

_base = None
_current = None
_lock = threading.RLock()


# ------------------------------------------------------------------ runtime
def _new_context(cert=SERVER_CRT, key=SERVER_KEY) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def _sni(sslobj, server_name, base_ctx):
    cur = _current
    if cur is not None and cur is not base_ctx:
        sslobj.context = cur
    return None


def attach(ctx: ssl.SSLContext):
    """Called once by run.py with uvicorn's SSLContext."""
    global _base
    _base = ctx
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.sni_callback = _sni
    reload()


def hot_reload_active() -> bool:
    return _base is not None


def reload() -> bool:
    global _current
    if _base is None:
        return False
    with _lock:
        _current = _new_context()
    log.info("TLS certificate reloaded")
    return True


# ------------------------------------------------------------------ settings
def default_hostnames() -> list:
    names = [os.environ.get("TLS_HOSTNAME", "") or "adac.local", "localhost", "127.0.0.1"]
    for extra in os.environ.get("TLS_EXTRA_SANS", "").split(","):
        extra = extra.strip()
        if extra:
            names.append(extra.split(":", 1)[1] if ":" in extra else extra)
    out = []
    for n in names:
        if n and n not in out:
            out.append(n)
    return out


def get_config() -> dict:
    c = db.get_setting("tls", None) or {}
    if "mode" not in c:
        c["mode"] = _guess_mode()
    c.setdefault("hostnames", default_hostnames())
    c.setdefault("validity_days", 90)
    c.setdefault("renew_days", 30)
    return c


def save_config(c: dict):
    db.set_setting("tls", c)


def _guess_mode() -> str:
    try:
        leaf = read_server_chain()[0]
        if pki.is_self_signed(leaf) and "Directory Admin Center" in leaf.subject.rfc4514_string():
            return "self_signed"
        return "uploaded"
    except Exception:
        return "self_signed"


# ------------------------------------------------------------------ files
def read_server_chain() -> list:
    with open(SERVER_CRT, "rb") as f:
        return pki.load_certs(f.read())


def read_ca():
    if not os.path.exists(CA_CRT):
        return None
    with open(CA_CRT, "rb") as f:
        certs = pki.load_certs(f.read())
    return certs[0] if certs else None


def read_issuer():
    """(issuer_chain, issuer_key) or (None, None)."""
    if not (os.path.exists(ISSUER_CRT) and os.path.exists(ISSUER_KEY)):
        return None, None
    with open(ISSUER_CRT, "rb") as f:
        chain = pki.load_certs(f.read())
    with open(ISSUER_KEY) as f:
        pem = crypto.decrypt(f.read().strip())
    if not pem:
        log.error("Cannot decrypt the stored issuing CA key (APP_SECRET_KEY changed?)")
        return chain, None
    return chain, pki.load_key(pem)


def _write(path, data: str, mode=0o644):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _backup():
    if not os.path.exists(SERVER_CRT):
        return
    bdir = os.path.join(CERT_DIR, "backup", time.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(bdir, exist_ok=True)
    for p in (SERVER_CRT, SERVER_KEY, CA_CRT):
        if os.path.exists(p):
            shutil.copy2(p, bdir)
    os.chmod(bdir, 0o700)
    root = os.path.join(CERT_DIR, "backup")
    for old in sorted(os.listdir(root))[:-5]:  # keep the last 5
        shutil.rmtree(os.path.join(root, old), ignore_errors=True)


def install(chain: list, key, ca=None):
    """Validate that the files load into an SSLContext, then swap them in and reload."""
    with _lock:
        os.makedirs(CERT_DIR, exist_ok=True)
        tmp_crt, tmp_key = SERVER_CRT + ".new", SERVER_KEY + ".new"
        _write(tmp_crt, pki.cert_pem(chain))
        _write(tmp_key, pki.key_pem(key), 0o600)
        try:
            _new_context(tmp_crt, tmp_key)
        except Exception as e:
            os.remove(tmp_crt)
            os.remove(tmp_key)
            raise pki.PkiError(f"The certificate and key could not be loaded by the TLS server: {e}")
        _backup()
        os.replace(tmp_key, SERVER_KEY)
        os.replace(tmp_crt, SERVER_CRT)
        if ca is not None:
            _write(CA_CRT, pki.cert_pem(ca))
        reload()


def store_issuer(chain: list, key):
    _write(ISSUER_CRT, pki.cert_pem(chain))
    _write(ISSUER_KEY, crypto.encrypt(pki.key_pem(key)), 0o600)


def forget_issuer():
    for p in (ISSUER_CRT, ISSUER_KEY):
        if os.path.exists(p):
            os.remove(p)


def clear_ca():
    if os.path.exists(CA_CRT):
        os.remove(CA_CRT)


# ------------------------------------------------------------------ issue / renew
def issue_now(cfg: dict | None = None) -> dict:
    """(Re)issue the server certificate for the current mode (issued / self_signed)."""
    cfg = cfg or get_config()
    if cfg["mode"] == "issued":
        chain, key = read_issuer()
        if not chain or key is None:
            raise pki.PkiError("No usable issuing CA is stored; import the intermediate CA again")
        bad = pki.check_name_constraints(chain, cfg["hostnames"])
        if bad:
            raise pki.PkiError("The issuing CA's name constraints do not allow: " + ", ".join(bad))
        leaf, leaf_key = pki.issue_server_cert(cfg["hostnames"], cfg["validity_days"], chain[0], key)
        # Serve leaf + issuing chain, but never the root (clients already have it).
        served = [leaf] + [c for c in chain if not pki.is_self_signed(c)]
        install(served, leaf_key)
    elif cfg["mode"] == "self_signed":
        leaf, leaf_key = pki.issue_server_cert(cfg["hostnames"], 825)
        install([leaf], leaf_key)
        clear_ca()
    else:
        raise pki.PkiError("An uploaded certificate cannot be renewed here; upload a new one")
    cfg["last_issued"] = time.time()
    save_config(cfg)
    return pki.describe(leaf)


def renew_threshold(cfg: dict) -> int:
    """Days-left at which to renew; never more than a third of the validity, so a
    short-lived certificate can't end up permanently 'due' and re-issued in a loop."""
    days = max(1, int(cfg.get("validity_days", 90)))
    return max(1, min(int(cfg.get("renew_days", 30)), days // 3 or 1))


def needs_renewal(cfg: dict) -> str:
    try:
        leaf = read_server_chain()[0]
    except Exception:
        return "certificate missing or unreadable"
    d = pki.describe(leaf)
    if cfg["mode"] == "issued" and d["days_left"] < renew_threshold(cfg):
        return f"expires in {d['days_left']} days"
    if cfg["mode"] == "self_signed" and d["days_left"] < 30:
        return f"expires in {d['days_left']} days"
    if cfg["mode"] in ("issued", "self_signed") and sorted(d["sans"]) != sorted(str(h).lower() for h in cfg["hostnames"]):
        return "host names changed"
    return ""


def maintain_once():
    cfg = get_config()
    if cfg["mode"] not in ("issued", "self_signed"):
        return
    why = needs_renewal(cfg)
    if why:
        log.info("Renewing web certificate (%s)", why)
        try:
            issue_now(cfg)
            db.audit("system", "system", "", "tls.renew", cfg["mode"], True, {"reason": why})
        except Exception as e:
            log.error("Automatic certificate renewal failed: %s", e)
            db.audit("system", "system", "", "tls.renew", cfg["mode"], False, {"reason": why, "error": str(e)})


def start_maintenance(interval=6 * 3600):
    def loop():
        time.sleep(30)
        while True:
            try:
                maintain_once()
            except Exception:
                log.exception("TLS maintenance failed")
            time.sleep(interval)
    threading.Thread(target=loop, daemon=True, name="tls-maintenance").start()
