"""Settings > Certificate: the web console's own HTTPS certificate.

Three modes:
  issued       you import your root CA + an intermediate (issuing) CA and its key;
               the console issues and renews its own server certificate from it.
  uploaded     you upload a ready-made server certificate + key (+ chain).
  self_signed  generated locally (default).
Private keys are accepted but never returned by the API.
"""
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel

from .. import pki, tlsrt
from ..sessions import audit, get as get_session, require_admin

router = APIRouter(prefix="/api/settings/tls", tags=["settings"])


def _admin(request: Request):
    s = get_session(request)
    require_admin(s)
    return s


def _fail(e: Exception):
    raise HTTPException(400, str(e))


def _clean_hosts(hosts) -> list:
    out = []
    for h in hosts or []:
        h = str(h).strip()
        if h and h.lower() not in [x.lower() for x in out]:
            out.append(h)
    return out


# ------------------------------------------------------------------ status
@router.get("")
def status(request: Request):
    _admin(request)
    cfg = tlsrt.get_config()
    out = {"mode": cfg["mode"], "hostnames": cfg["hostnames"], "validity_days": cfg["validity_days"],
           "renew_days": cfg["renew_days"], "hot_reload": tlsrt.hot_reload_active(),
           "server": None, "chain": [], "ca": None, "issuer": [], "issuer_key_stored": False, "warnings": []}
    try:
        chain = tlsrt.read_server_chain()
        out["server"] = pki.describe(chain[0])
        out["chain"] = [pki.describe(c) for c in chain[1:]]
    except Exception as e:
        out["warnings"].append(f"Cannot read the current certificate: {e}")
    ca = tlsrt.read_ca()
    if ca is not None:
        out["ca"] = pki.describe(ca)
    if cfg["mode"] == "issued":
        try:
            ichain, ikey = tlsrt.read_issuer()
            out["issuer"] = [pki.describe(c) for c in (ichain or [])]
            out["issuer_key_stored"] = ikey is not None
            if ichain and ikey is None:
                out["warnings"].append("The stored issuing CA key cannot be decrypted (APP_SECRET_KEY changed?). "
                                       "Automatic renewal is disabled until you import it again.")
        except Exception as e:
            out["warnings"].append(f"Cannot read the issuing CA: {e}")
    if out["server"]:
        why = tlsrt.needs_renewal(cfg) if cfg["mode"] != "uploaded" else ""
        if why:
            out["warnings"].append(f"Renewal pending: {why}")
        out["renew_at_days"] = tlsrt.renew_threshold(cfg)
        if cfg["mode"] == "uploaded" and out["server"]["days_left"] < 30:
            out["warnings"].append(f"The uploaded certificate expires in {out['server']['days_left']} days.")
    return out


# ------------------------------------------------------------------ shared validation
def _collect(body) -> tuple:
    """Return (key, primary_cert, other_certs) from PEM fields or a PFX."""
    if body.pfx:
        key, cert, extra = pki.load_pfx(body.pfx, body.pfx_password or "")
        return key, cert, extra + pki.load_certs(body.chain, "intermediate certificate(s)")
    certs = pki.load_certs(body.cert, "certificate")
    if not certs:
        raise pki.PkiError("A certificate is required")
    key = pki.load_key(body.key, body.key_password or "")
    if key is None:
        raise pki.PkiError("The private key is required")
    return key, certs[0], certs[1:] + pki.load_certs(body.chain, "intermediate certificate(s)")


def _roots(body, others):
    roots = pki.load_certs(body.ca, "root CA certificate")
    roots += [c for c in others if pki.is_self_signed(c) and c not in roots]
    return roots


class CertIn(BaseModel):
    cert: str = ""          # PEM (may include the chain), or base64:<DER>
    key: str = ""           # PEM / base64:<DER>
    key_password: str = ""
    chain: str = ""         # intermediate CA certificate(s)
    ca: str = ""            # root CA certificate
    pfx: str = ""           # base64:<PFX/P12>  (alternative to cert + key)
    pfx_password: str = ""
    hostnames: list[str] = []
    validity_days: int | None = None
    dry_run: bool = False


# ------------------------------------------------------------------ mode: issued (import a CA)
@router.post("/issuer")
def import_issuer(body: CertIn, request: Request):
    s = _admin(request)
    warnings = []
    try:
        key, issuer, others = _collect(body)
        if not pki.key_matches(key, issuer):
            raise pki.PkiError("The private key does not belong to the intermediate CA certificate")
        if not pki.is_ca(issuer):
            raise pki.PkiError("That certificate is not a CA (BasicConstraints CA:FALSE), so it cannot issue certificates. "
                               "To use a ready-made server certificate, choose “Upload a certificate”.")
        d = pki.describe(issuer)
        if not d["can_sign_certs"]:
            raise pki.PkiError("The CA certificate's Key Usage does not allow signing certificates (keyCertSign)")
        if d["expired"]:
            raise pki.PkiError("The intermediate CA certificate has expired")
        roots = _roots(body, others)
        chain, root, errs = pki.build_chain(issuer, others, roots)
        if errs:
            raise pki.PkiError("; ".join(errs))
        if d["self_signed"]:
            root = issuer
            warnings.append("You imported a root CA's key. Prefer a dedicated intermediate CA so the root key can stay offline.")
        elif root is None and body.ca.strip():
            raise pki.PkiError("The root CA certificate you supplied did not issue this intermediate CA "
                               "(or an intermediate in between is missing)")
        elif root is None:
            warnings.append("The chain could not be verified up to a root CA. Add the root CA certificate so the chain "
                            "can be checked and offered for download.")
        if d["path_length"] not in (0,) and not d["self_signed"]:
            warnings.append("The intermediate CA has no pathlen:0 limit; it could create further sub-CAs.")
        if not d["name_constraints"]:
            warnings.append("The intermediate CA has no name constraints, so its key (stored encrypted here) could sign "
                            "certificates for any website. A name-constrained intermediate is safer.")
        issuer_chain = [issuer] + chain
        cfg = tlsrt.get_config()
        hosts = _clean_hosts(body.hostnames) or cfg["hostnames"]
        bad = pki.check_name_constraints(issuer_chain + ([root] if root is not None else []), hosts)
        if bad:
            raise pki.PkiError("The CA's name constraints do not allow these names: " + ", ".join(bad))
        if body.dry_run:
            return {"ok": True, "dry_run": True, "issuer": d, "root": pki.describe(root) if root is not None else None,
                    "warnings": warnings}
        tlsrt.store_issuer(issuer_chain, key)
        cfg.update({"mode": "issued", "hostnames": hosts})
        if body.validity_days:
            cfg["validity_days"] = max(1, min(int(body.validity_days), 397))
        if root is not None and not d["self_signed"]:
            tlsrt._write(tlsrt.CA_CRT, pki.cert_pem(root))
        elif d["self_signed"]:
            tlsrt._write(tlsrt.CA_CRT, pki.cert_pem(issuer))
        else:
            tlsrt.clear_ca()
        leaf = tlsrt.issue_now(cfg)
    except pki.PkiError as e:
        audit(s, "tls.import_ca", "", False, {"error": str(e)})
        _fail(e)
    audit(s, "tls.import_ca", d["subject"], True, {"issuer_sha256": d["sha256"], "leaf_sha256": leaf["sha256"],
                                                  "hostnames": hosts})
    return {"ok": True, "server": leaf, "warnings": warnings}


# ------------------------------------------------------------------ mode: uploaded
@router.post("/upload")
def upload(body: CertIn, request: Request):
    s = _admin(request)
    warnings = []
    try:
        key, leaf, others = _collect(body)
        if not pki.key_matches(key, leaf):
            raise pki.PkiError("The private key does not match the certificate")
        d = pki.describe(leaf)
        if d["expired"]:
            raise pki.PkiError(f"The certificate expired on {d['not_after'][:10]}")
        if d["is_ca"]:
            raise pki.PkiError("That is a CA certificate, not a server certificate. To let the console issue its own "
                               "certificate from it, use “Issue from my CA”.")
        roots = _roots(body, others)
        chain, root, errs = pki.build_chain(leaf, others, roots)
        if errs:
            raise pki.PkiError("; ".join(errs))
        if root is None and not d["self_signed"] and body.ca.strip():
            raise pki.PkiError("The root CA certificate you supplied is not the root of this certificate's chain "
                               "(or an intermediate certificate is missing)")
        if root is None and not d["self_signed"]:
            warnings.append("The chain could not be verified up to a root CA (add the intermediate and root CA certificates).")
        unused = [c for c in others if c not in chain and c != root]
        if unused:
            warnings.append(f"{len(unused)} certificate(s) supplied are not part of this certificate's chain and were ignored.")
        if not d["sans"]:
            warnings.append("The certificate has no Subject Alternative Names; modern browsers will reject it.")
        if body.dry_run:
            return {"ok": True, "dry_run": True, "server": d, "chain": [pki.describe(c) for c in chain],
                    "root": pki.describe(root) if root is not None else None, "warnings": warnings}
        tlsrt.install([leaf] + chain, key, root)
        if root is None:
            tlsrt.clear_ca()
        tlsrt.forget_issuer()
        cfg = tlsrt.get_config()
        cfg["mode"] = "uploaded"
        cfg["hostnames"] = d["sans"] or cfg["hostnames"]
        tlsrt.save_config(cfg)
    except pki.PkiError as e:
        audit(s, "tls.upload", "", False, {"error": str(e)})
        _fail(e)
    audit(s, "tls.upload", d["subject"], True, {"sha256": d["sha256"], "sans": d["sans"]})
    return {"ok": True, "server": d, "warnings": warnings}


# ------------------------------------------------------------------ settings / renew / self-signed
class SettingsIn(BaseModel):
    hostnames: list[str]
    validity_days: int = 90
    renew_days: int = 30


@router.put("/settings")
def save_settings(body: SettingsIn, request: Request):
    s = _admin(request)
    hosts = _clean_hosts(body.hostnames)
    if not hosts:
        raise HTTPException(400, "At least one host name is required")
    cfg = tlsrt.get_config()
    days = max(1, min(int(body.validity_days), 397))
    renew = max(1, min(int(body.renew_days), days - 1 if days > 1 else 1))
    cfg.update({"hostnames": hosts, "validity_days": days, "renew_days": renew})
    leaf = None
    try:
        if cfg["mode"] in ("issued", "self_signed"):
            leaf = tlsrt.issue_now(cfg)  # applies the new names right away
        else:
            tlsrt.save_config(cfg)
    except pki.PkiError as e:
        _fail(e)
    audit(s, "tls.settings", "", True, {"hostnames": hosts, "validity_days": days, "renew_days": renew})
    return {"ok": True, "server": leaf}


@router.post("/renew")
def renew(request: Request):
    s = _admin(request)
    try:
        leaf = tlsrt.issue_now()
    except pki.PkiError as e:
        audit(s, "tls.renew", "", False, {"error": str(e)})
        _fail(e)
    audit(s, "tls.renew", leaf["subject"], True, {"sha256": leaf["sha256"]})
    return {"ok": True, "server": leaf}


class SelfSignedIn(BaseModel):
    hostnames: list[str] = []


@router.post("/self-signed")
def self_signed(body: SelfSignedIn, request: Request):
    s = _admin(request)
    cfg = tlsrt.get_config()
    cfg["mode"] = "self_signed"
    cfg["hostnames"] = _clean_hosts(body.hostnames) or cfg["hostnames"]
    try:
        leaf = tlsrt.issue_now(cfg)
    except pki.PkiError as e:
        _fail(e)
    tlsrt.forget_issuer()
    audit(s, "tls.self_signed", leaf["subject"], True, {"sha256": leaf["sha256"]})
    return {"ok": True, "server": leaf}


# ------------------------------------------------------------------ downloads (public certificates only)
@router.get("/download")
def download(request: Request, what: str = "server"):
    _admin(request)
    if what == "server":
        data, name = pki.cert_pem(tlsrt.read_server_chain()[0]), "adac-server.crt"
    elif what == "chain":
        data, name = pki.cert_pem(tlsrt.read_server_chain()), "adac-fullchain.crt"
    elif what == "ca":
        ca = tlsrt.read_ca()
        if ca is None:
            raise HTTPException(404, "No root CA certificate is stored")
        data, name = pki.cert_pem(ca), "adac-root-ca.crt"
    else:
        raise HTTPException(400, "what must be server, chain or ca")
    return Response(data, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
